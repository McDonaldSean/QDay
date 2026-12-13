// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Net;
using System.Net.Sockets;

namespace QDay.Azure.Internal.Tls;

/// <summary>
/// Opens the TCP connection of a probe: port 443 and no other, to an address that the name resolves to. It tries at most <see cref="MaxAddresses"/> addresses, one after the other, and each
/// attempt takes at most the time that is left of the probe. It sends nothing. An address that a probe never connects to is not tried: loopback, link-local (which holds the metadata address of a
/// virtual machine), multicast, broadcast and the unspecified address. Private addresses are allowed, because a private endpoint of the customer resolves to one.
/// </summary>
internal static class TlsConnector
{
    /// <summary>The only port a probe connects to.</summary>
    public const int Port = 443;

    /// <summary>The most addresses that are tried for one host.</summary>
    public const int MaxAddresses = 3;

    /// <summary>Opens the connection.</summary>
    /// <param name="host">The host name.</param>
    /// <param name="cancellationToken">Cancels the connection.</param>
    /// <returns>The stream of the connection.</returns>
    /// <exception cref="TlsConnectException">The name does not resolve, only to addresses that are not allowed, or no address could be connected to.</exception>
    public static async Task<Stream> ConnectAsync(string host, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(host);

        IPAddress[] resolved;
        try
        {
            resolved = await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
        }
        catch (SocketException)
        {
            throw new TlsConnectException(TlsProbeKind.NameNotResolved);
        }

        var addresses = resolved.Where(IsAllowed).Take(MaxAddresses).ToArray();
        if (addresses.Length == 0)
        {
            throw new TlsConnectException(resolved.Length == 0 ? TlsProbeKind.NameNotResolved : TlsProbeKind.AddressNotAllowed);
        }

        var failure = TlsProbeKind.Unreachable;
        foreach (var address in addresses)
        {
            var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(address, Port, cancellationToken).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (SocketException exception)
            {
                socket.Dispose();
                failure = exception.SocketErrorCode == SocketError.ConnectionRefused ? TlsProbeKind.Refused : TlsProbeKind.Unreachable;
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        throw new TlsConnectException(failure);
    }

    /// <summary>Checks whether a probe may connect to an address.</summary>
    /// <param name="address">The address.</param>
    /// <returns><see langword="false"/> for loopback, link-local, multicast, broadcast and unspecified addresses, also when an IPv6 address stands for one of them.</returns>
    public static bool IsAllowed(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);

        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any) || address.Equals(IPAddress.Broadcast))
        {
            return false;
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            return !address.IsIPv6LinkLocal && !address.IsIPv6Multicast;
        }

        var bytes = address.GetAddressBytes();
        return !(bytes[0] == 169 && bytes[1] == 254) && bytes[0] < 224;
    }
}

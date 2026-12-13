// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Net;
using System.Net.Sockets;

namespace QDay.Azure.Internal.Tls;

/// <summary>
/// Opens the TCP connection of a probe: port 443 and no other, to an address that the name resolves to. The name is resolved as a fully qualified name (with a trailing dot), so that the resolver
/// adds no search suffix of the machine. IPv4 addresses are tried before IPv6 ones, at most <see cref="MaxAttempts"/> attempts are made in all, and each attempt takes at most
/// <see cref="ConnectTimeout"/> and never more than the time that is left of the probe. It sends nothing. An address that a probe never connects to is not tried (see <see cref="IsAllowed"/>).
/// Private addresses are allowed: a custom domain can point to an internal address, and a private endpoint of the customer resolves to one; the probe then connects there.
/// </summary>
internal static class TlsConnector
{
    /// <summary>The only port a probe connects to.</summary>
    public const int Port = 443;

    /// <summary>The most connection attempts for one host.</summary>
    public const int MaxAttempts = 3;

    /// <summary>The longest one connection attempt takes. It is inside the time limit of the probe.</summary>
    public static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(5);

    // The wire server and the metadata-like address of the platform: a virtual machine reaches the platform through it, and it is never a customer endpoint.
    private static readonly IPAddress AzureWireServer = IPAddress.Parse("168.63.129.16");

    /// <summary>Opens the connection.</summary>
    /// <param name="host">The host name.</param>
    /// <param name="cancellationToken">Cancels the connection, and carries the time limit of the probe.</param>
    /// <returns>The stream of the connection.</returns>
    /// <exception cref="TlsConnectException">The name does not resolve, only to addresses that are not allowed, or no address could be connected to.</exception>
    public static async Task<Stream> ConnectAsync(string host, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(host);

        IPAddress[] resolved;
        try
        {
            resolved = await Dns.GetHostAddressesAsync(host + ".", cancellationToken).ConfigureAwait(false);
        }
        catch (SocketException)
        {
            throw new TlsConnectException(TlsProbeKind.NameNotResolved);
        }

        var addresses = Order(resolved).Take(MaxAttempts).ToArray();
        if (addresses.Length == 0)
        {
            throw new TlsConnectException(resolved.Length == 0 ? TlsProbeKind.NameNotResolved : TlsProbeKind.AddressNotAllowed);
        }

        var failure = TlsProbeKind.Unreachable;
        foreach (var address in addresses)
        {
            var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            using var attempt = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            attempt.CancelAfter(ConnectTimeout);
            try
            {
                await socket.ConnectAsync(address, Port, attempt.Token).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (SocketException exception)
            {
                socket.Dispose();
                failure = exception.SocketErrorCode == SocketError.ConnectionRefused ? TlsProbeKind.Refused : TlsProbeKind.Unreachable;
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                // The attempt ran out of its own time, not the probe out of its time: the next address may answer.
                socket.Dispose();
                failure = TlsProbeKind.Timeout;
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        throw new TlsConnectException(failure);
    }

    /// <summary>Picks the addresses to try: the allowed ones, IPv4 before IPv6 and otherwise in the order the resolver gave them.</summary>
    /// <param name="resolved">What the resolver returned.</param>
    /// <returns>The allowed addresses, without duplicates.</returns>
    public static IEnumerable<IPAddress> Order(IEnumerable<IPAddress> resolved)
    {
        ArgumentNullException.ThrowIfNull(resolved);

        var allowed = resolved.Where(IsAllowed).Distinct().ToArray();
        return allowed.Where(address => address.AddressFamily == AddressFamily.InterNetwork).Concat(allowed.Where(address => address.AddressFamily != AddressFamily.InterNetwork));
    }

    /// <summary>
    /// Checks whether a probe may connect to an address. Refused: <c>0.0.0.0/8</c>, loopback, link-local (<c>169.254.0.0/16</c> and <c>fe80::/10</c>), the Azure wire server <c>168.63.129.16</c>, site-local
    /// <c>fec0::/10</c>, multicast, broadcast and the reserved range from <c>240.0.0.0</c>. An IPv6 address that carries an IPv4 address (IPv4-mapped <c>::ffff:0:0/96</c>, IPv4-translated <c>::ffff:0:0:0/96</c>,
    /// NAT64 <c>64:ff9b::/96</c>, 6to4 <c>2002::/16</c> and IPv4-compatible <c>::/96</c>) is judged by the IPv4 address it carries. Allowed, on purpose: private addresses (RFC 1918, <c>100.64.0.0/10</c>, unique local <c>fc00::/7</c>).
    /// </summary>
    /// <param name="address">The address.</param>
    /// <returns><see langword="true"/> when the probe may connect to it.</returns>
    public static bool IsAllowed(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (TryGetEmbeddedIPv4(address.GetAddressBytes(), out var embedded))
            {
                return IsAllowed(embedded);
            }

            return !IPAddress.IsLoopback(address) && !address.IsIPv6LinkLocal && !address.IsIPv6SiteLocal && !address.IsIPv6Multicast && !address.Equals(IPAddress.IPv6Any);
        }

        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        var bytes = address.GetAddressBytes();
        return bytes[0] != 0 && bytes[0] != 127 && bytes[0] < 224 && !(bytes[0] == 169 && bytes[1] == 254) && !address.Equals(AzureWireServer);
    }

    private static bool TryGetEmbeddedIPv4(byte[] bytes, out IPAddress address)
    {
        var upperZero = bytes.AsSpan(0, 10).IndexOfAnyExcept((byte)0) < 0;

        // ::ffff:a.b.c.d (mapped), ::ffff:0:a.b.c.d (translated) and ::a.b.c.d (compatible; this includes :: and ::1, which then fall in 0.0.0.0/8).
        var embedded = (upperZero && bytes[10] == 0xFF && bytes[11] == 0xFF)
            || (bytes.AsSpan(0, 8).IndexOfAnyExcept((byte)0) < 0 && bytes[8] == 0xFF && bytes[9] == 0xFF && bytes[10] == 0 && bytes[11] == 0)
            || (upperZero && bytes[10] == 0 && bytes[11] == 0);
        if (embedded)
        {
            address = new IPAddress(bytes.AsSpan(12, 4));
            return true;
        }

        // NAT64 64:ff9b::/96 (RFC 6052): the IPv4 address is the last 4 bytes.
        if (bytes[0] == 0x00 && bytes[1] == 0x64 && bytes[2] == 0xFF && bytes[3] == 0x9B && bytes.AsSpan(4, 8).IndexOfAnyExcept((byte)0) < 0)
        {
            address = new IPAddress(bytes.AsSpan(12, 4));
            return true;
        }

        // 6to4 2002::/16: the IPv4 address follows the prefix.
        if (bytes[0] == 0x20 && bytes[1] == 0x02)
        {
            address = new IPAddress(bytes.AsSpan(2, 4));
            return true;
        }

        address = IPAddress.None;
        return false;
    }
}

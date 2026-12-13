// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;

namespace QDay.Azure.Internal.Tls;

/// <summary>Opens a connection to a host on port 443. It throws <see cref="TlsConnectException"/> when it cannot.</summary>
/// <param name="host">The host name.</param>
/// <param name="cancellationToken">Cancels the connection.</param>
/// <returns>The stream of the connection. The caller closes it.</returns>
internal delegate Task<Stream> TlsConnect(string host, CancellationToken cancellationToken);

/// <summary>
/// One probe: one connection, one ClientHello, the first record of the reply, and the end of the connection. This is the only place that writes to or reads from the network for the TLS probe, and its
/// limits are the limits of the probe:
/// <list type="bullet">
/// <item><description>One ClientHello (<see cref="TlsClientHello"/>) is written, and nothing else is ever written: no second hello, no key share, no certificate, no application data, no alert.</description></item>
/// <item><description>At most <c>5 + 2^14</c> bytes are read: the header of one record and its fragment. Nothing after the first record is read, and the first record is not read past what its header says.</description></item>
/// <item><description>The connection ends after the reply. The handshake is never completed.</description></item>
/// <item><description>The whole probe (connect, write, read) has one time limit, and there is no retry.</description></item>
/// </list>
/// </summary>
internal static class TlsProbe
{
    /// <summary>The longest a probe takes, from the start of the connection to the end of the reply.</summary>
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(10);

    /// <summary>Probes one host.</summary>
    /// <param name="connect">Opens the connection.</param>
    /// <param name="host">The host name, which a probe already checked is a plain DNS name.</param>
    /// <param name="offer">Which groups to offer.</param>
    /// <param name="timeout">The time limit of the whole probe.</param>
    /// <param name="timeProvider">The clock of the time limit.</param>
    /// <param name="cancellationToken">The caller's token.</param>
    /// <returns>What the probe found out. A failure of the network is a result and not an exception.</returns>
    /// <exception cref="OperationCanceledException">The caller cancelled.</exception>
    public static async Task<TlsProbeResult> RunAsync(TlsConnect connect, string host, TlsOffer offer, TimeSpan timeout, TimeProvider timeProvider, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(connect);
        ArgumentNullException.ThrowIfNull(host);
        ArgumentNullException.ThrowIfNull(timeProvider);

        using var timeLimit = new CancellationTokenSource(timeout, timeProvider);
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeLimit.Token);

        try
        {
            var stream = await connect(host, limit.Token).ConfigureAwait(false);
            await using (stream.ConfigureAwait(false))
            {
                return await ExchangeAsync(stream, host, offer, limit.Token).ConfigureAwait(false);
            }
        }
        catch (TlsConnectException exception)
        {
            return TlsProbeResult.Of(exception.Kind);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return TlsProbeResult.Of(TlsProbeKind.Timeout);
        }
        catch (Exception exception) when (exception is IOException or System.Net.Sockets.SocketException or ObjectDisposedException)
        {
            // The server reset the connection while the hello was written, or the stream was torn down.
            return TlsProbeResult.Of(TlsProbeKind.Closed);
        }
    }

    /// <summary>Writes the ClientHello to a stream and reads the first record of the reply. It does not close the stream.</summary>
    /// <param name="stream">The stream of a connection.</param>
    /// <param name="host">The host name for the server_name extension.</param>
    /// <param name="offer">Which groups to offer.</param>
    /// <param name="cancellationToken">Cancels the exchange.</param>
    /// <returns>What the reply says.</returns>
    public static async Task<TlsProbeResult> ExchangeAsync(Stream stream, string host, TlsOffer offer, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);

        var random = new byte[TlsClientHello.RandomLength];
        var sessionId = new byte[TlsClientHello.SessionIdLength];
        RandomNumberGenerator.Fill(random);
        RandomNumberGenerator.Fill(sessionId);

        var hello = TlsClientHello.Build(host, offer, random, sessionId);
        await stream.WriteAsync(hello, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);

        return await ReadReplyAsync(stream, TlsGroups.Offered(offer), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Reads one record from a stream and parses it. It reads the 5 bytes of the header, then the fragment the header announces (at most 2^14 bytes), and not a byte more.</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="offeredGroups">The groups of the ClientHello.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    /// <returns>What the record says; <see cref="TlsProbeKind.Closed"/> when the stream ends before any byte.</returns>
    public static async Task<TlsProbeResult> ReadReplyAsync(Stream stream, ushort[] offeredGroups, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(offeredGroups);

        var header = new byte[TlsServerReply.HeaderLength];
        var headerRead = await ReadAtLeastAsync(stream, header, cancellationToken).ConfigureAwait(false);
        if (headerRead == 0)
        {
            return TlsProbeResult.Of(TlsProbeKind.Closed);
        }

        // The fragment is allocated only after the header said that it is a record of at most 2^14 bytes.
        if (headerRead < header.Length || !TlsServerReply.TryReadHeader(header, out var contentType, out var length))
        {
            return TlsProbeResult.Of(TlsProbeKind.Malformed);
        }

        var fragment = new byte[length];
        if (await ReadAtLeastAsync(stream, fragment, cancellationToken).ConfigureAwait(false) < length)
        {
            return TlsProbeResult.Of(TlsProbeKind.Malformed);
        }

        return TlsServerReply.Parse(contentType, fragment, offeredGroups);
    }

    // Fills the memory unless the stream ends first. Returns how many bytes it read.
    private static async Task<int> ReadAtLeastAsync(Stream stream, Memory<byte> memory, CancellationToken cancellationToken)
    {
        var total = 0;
        while (total < memory.Length)
        {
            var count = await stream.ReadAsync(memory[total..], cancellationToken).ConfigureAwait(false);
            if (count <= 0)
            {
                break;
            }

            total += count;
        }

        return total;
    }
}

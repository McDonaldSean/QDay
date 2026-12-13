// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

namespace QDay.Azure.Internal.Tls;

/// <summary>
/// Reads the first record that a server sends after a ClientHello: a ServerHello of TLS 1.2, a ServerHello of TLS 1.3, a HelloRetryRequest or an alert (RFC 8446 sections 4.1.3, 4.1.4, 4.2.8 and 6).
/// Every byte comes from the network and is treated as hostile: each length is checked against what is left, a record is at most 2^14 bytes (section 5.1), an extension may appear once, and a
/// group or a cipher suite that the probe did not offer is not believed. Anything else is <see cref="TlsProbeKind.Malformed"/>. The parser looks at nothing after the first handshake message.
/// </summary>
internal static class TlsServerReply
{
    /// <summary>The largest fragment of a TLS record (RFC 8446 section 5.1).</summary>
    public const int MaxFragmentLength = 1 << 14;

    /// <summary>The size of a record header: content type, legacy_record_version and length.</summary>
    public const int HeaderLength = 5;

    private const byte AlertRecord = 21;
    private const byte HandshakeRecord = 22;
    private const byte ServerHelloType = 2;
    private const ushort SupportedVersions = 43;
    private const ushort KeyShare = 51;
    private const ushort Tls13 = 0x0304;
    private const int MaxExtensions = 16;

    // The Random of a HelloRetryRequest: the SHA-256 of "HelloRetryRequest" (RFC 8446 section 4.1.3).
    private static ReadOnlySpan<byte> HelloRetryRequestRandom =>
    [
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
        0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
    ];

    /// <summary>Checks the header of a record and says how long its fragment is.</summary>
    /// <param name="header">The first 5 bytes.</param>
    /// <param name="contentType">The content type.</param>
    /// <param name="length">The length of the fragment that follows.</param>
    /// <returns><see langword="false"/> when this is not a TLS record that a server may send now: an alert or a handshake record, of a legacy version 3.x, of at most 2^14 bytes and not empty.</returns>
    public static bool TryReadHeader(ReadOnlySpan<byte> header, out byte contentType, out int length)
    {
        contentType = 0;
        length = 0;

        var reader = new TlsReader(header);
        if (!reader.TryReadByte(out contentType) || !reader.TryReadUInt16(out var version) || !reader.TryReadUInt16(out var fragmentLength))
        {
            return false;
        }

        length = fragmentLength;
        return contentType is AlertRecord or HandshakeRecord && (version >> 8) == 3 && length is > 0 and <= MaxFragmentLength;
    }

    /// <summary>Parses the fragment of the first record.</summary>
    /// <param name="contentType">The content type of the record (21 or 22).</param>
    /// <param name="fragment">The fragment, exactly as long as the header said.</param>
    /// <param name="offeredGroups">The groups of the ClientHello. A group that is not in it is not believed.</param>
    /// <returns>What the reply says.</returns>
    public static TlsProbeResult Parse(byte contentType, ReadOnlySpan<byte> fragment, ReadOnlySpan<ushort> offeredGroups)
    {
        return contentType switch
        {
            AlertRecord => ParseAlert(fragment),
            HandshakeRecord => ParseServerHello(fragment, offeredGroups),
            _ => Malformed,
        };
    }

    private static TlsProbeResult Malformed => TlsProbeResult.Of(TlsProbeKind.Malformed);

    private static TlsProbeResult ParseAlert(ReadOnlySpan<byte> fragment)
    {
        // A record of type alert holds exactly one alert of two bytes: level and description (RFC 8446 sections 5.1 and 6).
        var reader = new TlsReader(fragment);
        if (fragment.Length != 2 || !reader.TryReadByte(out var level) || !reader.TryReadByte(out var description) || level is not (1 or 2))
        {
            return Malformed;
        }

        return new TlsProbeResult { Kind = TlsProbeKind.Alert, AlertDescription = description };
    }

    private static TlsProbeResult ParseServerHello(ReadOnlySpan<byte> fragment, ReadOnlySpan<ushort> offeredGroups)
    {
        var reader = new TlsReader(fragment);
        if (!reader.TryReadByte(out var type) || type != ServerHelloType || !reader.TryReadUInt24(out var length) || !reader.TryRead(length, out var body))
        {
            // A hello that does not fit the first record is not read: a ServerHello is a few dozen bytes, and the probe reads one record.
            return Malformed;
        }

        var hello = new TlsReader(body);
        if (!hello.TryReadUInt16(out var legacyVersion)
            || !hello.TryRead(32, out var random)
            || !hello.TryReadByte(out var sessionIdLength) || sessionIdLength > 32 || !hello.TryRead(sessionIdLength, out _)
            || !hello.TryReadUInt16(out var cipherSuite)
            || !hello.TryReadByte(out var compression) || compression != 0)
        {
            return Malformed;
        }

        ushort? selectedVersion = null;
        ushort? group = null;
        var keyShareIsGroupOnly = false;
        if (hello.Remaining > 0 && !TryReadExtensions(ref hello, out selectedVersion, out group, out keyShareIsGroupOnly))
        {
            return Malformed;
        }

        if (random.SequenceEqual(HelloRetryRequestRandom))
        {
            // A HelloRetryRequest must name TLS 1.3, and its key_share holds the selected group and nothing else (section 4.2.8). A group that was not offered is not believed.
            if (selectedVersion != Tls13 || (group is { } named && (!keyShareIsGroupOnly || !Offers(offeredGroups, named))))
            {
                return Malformed;
            }

            return new TlsProbeResult { Kind = TlsProbeKind.HelloRetryRequest, Version = Tls13, CipherSuite = cipherSuite, Group = group };
        }

        if (selectedVersion is { } version)
        {
            // A TLS 1.3 ServerHello: its key_share carries the group of the share it chose.
            if (version != Tls13 || legacyVersion != 0x0303 || group is not { } chosen || keyShareIsGroupOnly || !Offers(offeredGroups, chosen))
            {
                return Malformed;
            }

            return new TlsProbeResult { Kind = TlsProbeKind.ServerHello, Version = Tls13, CipherSuite = cipherSuite, Group = chosen };
        }

        // TLS 1.2 or older: the cipher suite says how keys are established, and it must be one that was offered.
        if (legacyVersion is < 0x0300 or > 0x0303 || !TlsCipherSuites.TryGetKeyExchange(cipherSuite, out var keyExchange))
        {
            return Malformed;
        }

        return new TlsProbeResult { Kind = TlsProbeKind.ServerHello, Version = legacyVersion, CipherSuite = cipherSuite, KeyExchange = keyExchange };
    }

    private static bool TryReadExtensions(ref TlsReader hello, out ushort? selectedVersion, out ushort? group, out bool keyShareIsGroupOnly)
    {
        selectedVersion = null;
        group = null;
        keyShareIsGroupOnly = false;

        if (!hello.TryReadUInt16(out var total) || total != hello.Remaining || !hello.TryRead(total, out var data))
        {
            return false;
        }

        var reader = new TlsReader(data);

        // A ServerHello has a handful of extensions. More than 16 is not believed, so the list of types seen needs no allocation.
        Span<ushort> seen = stackalloc ushort[MaxExtensions];
        var count = 0;
        while (reader.Remaining > 0)
        {
            if (!reader.TryReadUInt16(out var type) || !reader.TryReadUInt16(out var length) || !reader.TryRead(length, out var extension) || count == MaxExtensions || seen[..count].Contains(type))
            {
                return false;
            }

            seen[count++] = type;

            var content = new TlsReader(extension);
            if (type == SupportedVersions)
            {
                if (extension.Length != 2 || !content.TryReadUInt16(out var value))
                {
                    return false;
                }

                selectedVersion = value;
            }
            else if (type == KeyShare)
            {
                // In a HelloRetryRequest the extension is the selected group alone; in a ServerHello it is a group and a key exchange value with its length.
                if (!content.TryReadUInt16(out var value))
                {
                    return false;
                }

                group = value;
                if (content.Remaining == 0)
                {
                    keyShareIsGroupOnly = true;
                }
                else if (!content.TryReadUInt16(out var keyLength) || keyLength == 0 || keyLength != content.Remaining)
                {
                    return false;
                }
            }
        }

        return true;
    }

    private static bool Offers(ReadOnlySpan<ushort> offeredGroups, ushort group) => offeredGroups.Contains(group);
}

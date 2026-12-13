// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using QDay.Azure.Internal.Tls;

namespace QDay.Azure.Tests;

/// <summary>Builds the records a server sends after a ClientHello, byte by byte as RFC 8446 describes them, so that a test needs no server.</summary>
internal static class TlsReplies
{
    // The Random of a HelloRetryRequest: the SHA-256 of "HelloRetryRequest" (RFC 8446 section 4.1.3).
    public static readonly byte[] HelloRetryRequestRandom =
    [
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
        0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
    ];

    public static byte[] Extension(ushort type, params byte[] data) => [.. U16(type), .. U16((ushort)data.Length), .. data];

    public static byte[] SupportedVersions(ushort version) => Extension(43, [.. U16(version)]);

    // In a HelloRetryRequest the key_share is the selected group alone (section 4.2.8).
    public static byte[] RetryKeyShare(ushort group) => Extension(51, [.. U16(group)]);

    // In a ServerHello the key_share is a group and a key exchange value with its length.
    public static byte[] ServerKeyShare(ushort group) => Extension(51, [.. U16(group), .. U16(4), 1, 2, 3, 4]);

    public static byte[] ServerHello(ushort legacyVersion, byte[] random, ushort suite, params byte[][] extensions)
    {
        byte[] body =
        [
            .. U16(legacyVersion),
            .. random,
            32, .. new byte[32],
            .. U16(suite),
            0,
            .. U16((ushort)extensions.Sum(extension => extension.Length)),
            .. extensions.SelectMany(extension => extension),
        ];

        return [2, (byte)(body.Length >> 16), (byte)(body.Length >> 8), (byte)body.Length, .. body];
    }

    public static byte[] HelloRetryRequest(ushort group) =>
        ServerHello(0x0303, HelloRetryRequestRandom, 0x1301, SupportedVersions(0x0304), RetryKeyShare(group));

    public static byte[] Tls13ServerHello(ushort group) =>
        ServerHello(0x0303, new byte[32], 0x1301, ServerKeyShare(group), SupportedVersions(0x0304));

    public static byte[] Tls12ServerHello(ushort suite) => ServerHello(0x0303, new byte[32], suite);

    public static byte[] Record(byte type, byte[] fragment, ushort version = 0x0303) => [type, .. U16(version), .. U16((ushort)fragment.Length), .. fragment];

    public static byte[] HandshakeRecord(byte[] message) => Record(22, message);

    public static byte[] Alert(byte description, byte level = 2) => Record(21, [level, description]);

    // The fragment of a handshake record, which Parse takes without the header.
    public static TlsProbeResult Parse(byte[] message, ushort[]? offered = null) => TlsServerReply.Parse(22, message, offered ?? TlsGroups.Offered(TlsOffer.PostQuantumFirst));

    private static byte[] U16(ushort value) => [(byte)(value >> 8), (byte)value];
}

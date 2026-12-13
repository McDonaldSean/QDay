// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Text;

namespace QDay.Azure.Internal.Tls;

/// <summary>
/// Builds the one ClientHello that a probe sends. It holds no key: its <c>key_share</c> extension is empty, which RFC 8446 section 4.2.8 allows ("Clients MAY send an empty client_shares vector in
/// order to request group selection from the server"). A TLS 1.3 server that supports a group of the <c>supported_groups</c> then answers with a HelloRetryRequest that names it (section 4.1.4), and
/// a server without a group in common answers with an alert. A server that does not speak TLS 1.3 answers with a ServerHello of TLS 1.2.
/// <para>
/// The bytes, in order: a TLSPlaintext record (type 22, legacy_record_version 0x0301, length) that holds one Handshake message (type 1, 3-byte length) of a ClientHello (RFC 8446 section 4.1.2):
/// legacy_version 0x0303, 32 random bytes, a 32-byte legacy_session_id (compatibility mode, appendix D.4), the cipher suites (the three of TLS 1.3, then ordinary TLS 1.2 suites), one compression
/// method (null), and the extensions server_name (0), supported_groups (10), signature_algorithms (13), supported_versions (43: TLS 1.3 and TLS 1.2) and an empty key_share (51).
/// </para>
/// </summary>
internal static class TlsClientHello
{
    /// <summary>The longest host name a ClientHello carries (a DNS name is at most 253 characters).</summary>
    public const int MaxHostLength = 253;

    internal const byte HandshakeRecord = 22;
    internal const byte ClientHelloType = 1;
    internal const int RandomLength = 32;
    internal const int SessionIdLength = 32;

    private const int BufferSize = 1024;
    private const ushort ServerName = 0;
    private const ushort SupportedGroups = 10;
    private const ushort SignatureAlgorithms = 13;
    private const ushort SupportedVersions = 43;
    private const ushort KeyShare = 51;

    // rsa_pss_rsae_sha256/384/512, ecdsa_secp256r1_sha256, ecdsa_secp384r1_sha384, ecdsa_secp521r1_sha512, ed25519, rsa_pkcs1_sha256/384/512 (RFC 8446 section 4.2.3).
    private static readonly ushort[] Signatures = [0x0804, 0x0805, 0x0806, 0x0403, 0x0503, 0x0603, 0x0807, 0x0401, 0x0501, 0x0601];

    /// <summary>Builds the record.</summary>
    /// <param name="host">The host name for the server_name extension: ASCII, 1 to 253 characters.</param>
    /// <param name="offer">Which groups to offer.</param>
    /// <param name="random">The 32 bytes of the Random field.</param>
    /// <param name="sessionId">The 32 bytes of the legacy_session_id.</param>
    /// <returns>The bytes to send.</returns>
    /// <exception cref="ArgumentException">The host is empty, longer than 253 characters or not ASCII, or a byte array has the wrong length.</exception>
    public static byte[] Build(string host, TlsOffer offer, ReadOnlySpan<byte> random, ReadOnlySpan<byte> sessionId)
    {
        ArgumentNullException.ThrowIfNull(host);
        if (host.Length is 0 or > MaxHostLength || !Ascii.IsValid(host))
        {
            throw new ArgumentException("The host must be 1 to 253 ASCII characters.", nameof(host));
        }

        if (random.Length != RandomLength)
        {
            throw new ArgumentException("The random value must be 32 bytes.", nameof(random));
        }

        if (sessionId.Length != SessionIdLength)
        {
            throw new ArgumentException("The session ID must be 32 bytes.", nameof(sessionId));
        }

        var writer = new TlsWriter(new byte[BufferSize]);

        writer.WriteByte(HandshakeRecord);
        writer.WriteUInt16(0x0301);
        var record = writer.BeginVector(2);

        writer.WriteByte(ClientHelloType);
        var handshake = writer.BeginVector(3);

        writer.WriteUInt16(0x0303);
        writer.WriteBytes(random);
        writer.WriteByte(SessionIdLength);
        writer.WriteBytes(sessionId);

        var suites = writer.BeginVector(2);
        TlsCipherSuites.Write(ref writer);
        writer.EndVector(suites, 2);

        writer.WriteByte(1);
        writer.WriteByte(0);

        var extensions = writer.BeginVector(2);

        writer.WriteUInt16(ServerName);
        var serverName = writer.BeginVector(2);
        var nameList = writer.BeginVector(2);
        writer.WriteByte(0);
        var hostName = writer.BeginVector(2);
        writer.WriteBytes(Encoding.ASCII.GetBytes(host));
        writer.EndVector(hostName, 2);
        writer.EndVector(nameList, 2);
        writer.EndVector(serverName, 2);

        writer.WriteUInt16(SupportedGroups);
        var groupsExtension = writer.BeginVector(2);
        var groups = writer.BeginVector(2);
        foreach (var group in TlsGroups.Offered(offer))
        {
            writer.WriteUInt16(group);
        }

        writer.EndVector(groups, 2);
        writer.EndVector(groupsExtension, 2);

        writer.WriteUInt16(SignatureAlgorithms);
        var signaturesExtension = writer.BeginVector(2);
        var signatures = writer.BeginVector(2);
        foreach (var signature in Signatures)
        {
            writer.WriteUInt16(signature);
        }

        writer.EndVector(signatures, 2);
        writer.EndVector(signaturesExtension, 2);

        writer.WriteUInt16(SupportedVersions);
        var versionsExtension = writer.BeginVector(2);
        var versions = writer.BeginVector(1);
        writer.WriteUInt16(0x0304);
        writer.WriteUInt16(0x0303);
        writer.EndVector(versions, 1);
        writer.EndVector(versionsExtension, 2);

        // No key is generated and none is sent: the list of key shares is empty.
        writer.WriteUInt16(KeyShare);
        var keyShareExtension = writer.BeginVector(2);
        var shares = writer.BeginVector(2);
        writer.EndVector(shares, 2);
        writer.EndVector(keyShareExtension, 2);

        writer.EndVector(extensions, 2);
        writer.EndVector(handshake, 3);
        writer.EndVector(record, 2);

        return writer.ToArray();
    }
}

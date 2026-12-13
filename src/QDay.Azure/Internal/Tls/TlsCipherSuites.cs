// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

namespace QDay.Azure.Internal.Tls;

/// <summary>How a TLS 1.2 cipher suite establishes its keys.</summary>
internal enum TlsKeyExchange
{
    /// <summary>Elliptic-curve Diffie-Hellman.</summary>
    Ecdhe = 1,

    /// <summary>Finite-field Diffie-Hellman.</summary>
    Dhe = 2,

    /// <summary>The client encrypts the secret with the server's RSA key: no forward secrecy at all.</summary>
    Rsa = 3,
}

/// <summary>
/// The cipher suites a probe offers: the three of TLS 1.3 (RFC 8446 appendix B.4) and ordinary suites of TLS 1.2 (IANA registry "TLS Cipher Suites"), so that a server that does not speak TLS 1.3
/// answers with a ServerHello of TLS 1.2. The name of a TLS 1.2 suite says how it establishes keys.
/// </summary>
internal static class TlsCipherSuites
{
    private static readonly ushort[] Tls13 = [0x1301, 0x1302, 0x1303];

    private static readonly (ushort Suite, TlsKeyExchange KeyExchange)[] Tls12 =
    [
        (0xC02B, TlsKeyExchange.Ecdhe), // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        (0xC02F, TlsKeyExchange.Ecdhe), // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        (0xC02C, TlsKeyExchange.Ecdhe), // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        (0xC030, TlsKeyExchange.Ecdhe), // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        (0xCCA9, TlsKeyExchange.Ecdhe), // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        (0xCCA8, TlsKeyExchange.Ecdhe), // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        (0xC013, TlsKeyExchange.Ecdhe), // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
        (0xC014, TlsKeyExchange.Ecdhe), // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
        (0x009E, TlsKeyExchange.Dhe), // TLS_DHE_RSA_WITH_AES_128_GCM_SHA256
        (0x009F, TlsKeyExchange.Dhe), // TLS_DHE_RSA_WITH_AES_256_GCM_SHA384
        (0x009C, TlsKeyExchange.Rsa), // TLS_RSA_WITH_AES_128_GCM_SHA256
        (0x009D, TlsKeyExchange.Rsa), // TLS_RSA_WITH_AES_256_GCM_SHA384
        (0x002F, TlsKeyExchange.Rsa), // TLS_RSA_WITH_AES_128_CBC_SHA
        (0x0035, TlsKeyExchange.Rsa), // TLS_RSA_WITH_AES_256_CBC_SHA
    ];

    /// <summary>Gets the number of suites in the ClientHello.</summary>
    public static int Count => Tls13.Length + Tls12.Length;

    /// <summary>Writes the suites in the order of the ClientHello (TLS 1.3 first), without their length.</summary>
    /// <param name="writer">The writer.</param>
    public static void Write(ref TlsWriter writer)
    {
        foreach (var suite in Tls13)
        {
            writer.WriteUInt16(suite);
        }

        foreach (var (suite, _) in Tls12)
        {
            writer.WriteUInt16(suite);
        }
    }

    /// <summary>Finds how an offered TLS 1.2 suite establishes keys.</summary>
    /// <param name="suite">The code point the server chose.</param>
    /// <param name="keyExchange">The key exchange.</param>
    /// <returns><see langword="true"/> when the suite is one of the TLS 1.2 suites that were offered.</returns>
    public static bool TryGetKeyExchange(ushort suite, out TlsKeyExchange keyExchange)
    {
        foreach (var (candidate, exchange) in Tls12)
        {
            if (candidate == suite)
            {
                keyExchange = exchange;
                return true;
            }
        }

        keyExchange = default;
        return false;
    }
}

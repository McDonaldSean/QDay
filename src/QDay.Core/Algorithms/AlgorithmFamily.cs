// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Core.Algorithms;

/// <summary>The mathematical family an algorithm belongs to.</summary>
public enum AlgorithmFamily
{
    /// <summary>The family is not recognised.</summary>
    Unknown = 0,

    /// <summary>RSA, including RSASSA-PSS and RSAES-OAEP.</summary>
    Rsa = 1,

    /// <summary>The Digital Signature Algorithm.</summary>
    Dsa = 2,

    /// <summary>Finite-field Diffie-Hellman.</summary>
    DiffieHellman = 3,

    /// <summary>Elliptic-curve algorithms on a named curve: ECDSA and ECDH.</summary>
    EllipticCurve = 4,

    /// <summary>Edwards-curve signatures: Ed25519 and Ed448.</summary>
    EdDsa = 5,

    /// <summary>Montgomery-curve key agreement: X25519 and X448.</summary>
    MontgomeryDh = 6,

    /// <summary>ML-KEM (FIPS 203).</summary>
    MlKem = 20,

    /// <summary>ML-DSA (FIPS 204).</summary>
    MlDsa = 21,

    /// <summary>SLH-DSA (FIPS 205).</summary>
    SlhDsa = 22,

    /// <summary>Leighton-Micali hash-based signatures, including HSS.</summary>
    Lms = 23,

    /// <summary>The eXtended Merkle Signature Scheme, including XMSS^MT.</summary>
    Xmss = 24,

    /// <summary>A hybrid key exchange that combines a classical and a post-quantum algorithm.</summary>
    HybridKeyExchange = 40,

    /// <summary>A composite signature that combines a classical and a post-quantum algorithm.</summary>
    CompositeSignature = 41,

    /// <summary>The Advanced Encryption Standard.</summary>
    Aes = 60,

    /// <summary>Triple DES.</summary>
    TripleDes = 61,

    /// <summary>The ChaCha20 stream cipher.</summary>
    ChaCha20 = 62,
}

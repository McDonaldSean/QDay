// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Algorithms;

namespace QDay.Core.Tests;

/// <summary>Expected catalog contents, written out independently of the catalog's own tables.</summary>
internal static class AlgorithmExpectations
{
    private const string Nist = "2.16.840.1.101.3.4.3.";

    // oid, family, name when no size or curve is supplied, safety
    public static TheoryData<string, AlgorithmFamily, string, QuantumSafety> PublicKeyOids { get; } = new()
    {
        { "1.2.840.113549.1.1.1", AlgorithmFamily.Rsa, "RSA", QuantumSafety.Vulnerable },
        { "1.2.840.113549.1.1.10", AlgorithmFamily.Rsa, "RSA", QuantumSafety.Vulnerable },
        { "1.2.840.113549.1.1.7", AlgorithmFamily.Rsa, "RSA", QuantumSafety.Vulnerable },
        { "1.2.840.10040.4.1", AlgorithmFamily.Dsa, "DSA", QuantumSafety.Vulnerable },
        { "1.2.840.10046.2.1", AlgorithmFamily.DiffieHellman, "DH", QuantumSafety.Vulnerable },
        { "1.2.840.113549.1.3.1", AlgorithmFamily.DiffieHellman, "DH", QuantumSafety.Vulnerable },
        { "1.2.840.10045.2.1", AlgorithmFamily.EllipticCurve, "EC", QuantumSafety.Vulnerable },
        { "1.3.101.110", AlgorithmFamily.MontgomeryDh, "X25519", QuantumSafety.Vulnerable },
        { "1.3.101.111", AlgorithmFamily.MontgomeryDh, "X448", QuantumSafety.Vulnerable },
        { "1.3.101.112", AlgorithmFamily.EdDsa, "Ed25519", QuantumSafety.Vulnerable },
        { "1.3.101.113", AlgorithmFamily.EdDsa, "Ed448", QuantumSafety.Vulnerable },
        { "2.16.840.1.101.3.4.4.1", AlgorithmFamily.MlKem, "ML-KEM-512", QuantumSafety.Safe },
        { "2.16.840.1.101.3.4.4.2", AlgorithmFamily.MlKem, "ML-KEM-768", QuantumSafety.Safe },
        { "2.16.840.1.101.3.4.4.3", AlgorithmFamily.MlKem, "ML-KEM-1024", QuantumSafety.Safe },
        { Nist + "17", AlgorithmFamily.MlDsa, "ML-DSA-44", QuantumSafety.Safe },
        { Nist + "18", AlgorithmFamily.MlDsa, "ML-DSA-65", QuantumSafety.Safe },
        { Nist + "19", AlgorithmFamily.MlDsa, "ML-DSA-87", QuantumSafety.Safe },
        { Nist + "20", AlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-128s", QuantumSafety.Safe },
        { Nist + "21", AlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-128f", QuantumSafety.Safe },
        { Nist + "22", AlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-192s", QuantumSafety.Safe },
        { Nist + "23", AlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-192f", QuantumSafety.Safe },
        { Nist + "24", AlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-256s", QuantumSafety.Safe },
        { Nist + "25", AlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-256f", QuantumSafety.Safe },
        { Nist + "26", AlgorithmFamily.SlhDsa, "SLH-DSA-SHAKE-128s", QuantumSafety.Safe },
        { Nist + "27", AlgorithmFamily.SlhDsa, "SLH-DSA-SHAKE-128f", QuantumSafety.Safe },
        { Nist + "28", AlgorithmFamily.SlhDsa, "SLH-DSA-SHAKE-192s", QuantumSafety.Safe },
        { Nist + "29", AlgorithmFamily.SlhDsa, "SLH-DSA-SHAKE-192f", QuantumSafety.Safe },
        { Nist + "30", AlgorithmFamily.SlhDsa, "SLH-DSA-SHAKE-256s", QuantumSafety.Safe },
        { Nist + "31", AlgorithmFamily.SlhDsa, "SLH-DSA-SHAKE-256f", QuantumSafety.Safe },
        { "1.2.840.113549.1.9.16.3.17", AlgorithmFamily.Lms, "HSS-LMS", QuantumSafety.Safe },
        { "1.3.6.1.5.5.7.6.34", AlgorithmFamily.Xmss, "XMSS", QuantumSafety.Safe },
        { "1.3.6.1.5.5.7.6.35", AlgorithmFamily.Xmss, "XMSS-MT", QuantumSafety.Safe },
    };

    // curve oid, canonical curve name, key size
    public static TheoryData<string, string, int> Curves { get; } = new()
    {
        { "1.2.840.10045.3.1.7", "P-256", 256 },
        { "1.3.132.0.34", "P-384", 384 },
        { "1.3.132.0.35", "P-521", 521 },
        { "1.3.132.0.33", "P-224", 224 },
        { "1.3.132.0.10", "secp256k1", 256 },
        { "1.3.36.3.3.2.8.1.1.7", "brainpoolP256r1", 256 },
        { "1.3.36.3.3.2.8.1.1.11", "brainpoolP384r1", 384 },
        { "1.3.36.3.3.2.8.1.1.13", "brainpoolP512r1", 512 },
    };

    // oid, family, name, hash, safety
    public static TheoryData<string, AlgorithmFamily, string, string?, QuantumSafety> SignatureOids { get; } = new()
    {
        { "1.2.840.113549.1.1.2", AlgorithmFamily.Rsa, "MD2withRSA", "MD2", QuantumSafety.Vulnerable },
        { "1.2.840.113549.1.1.3", AlgorithmFamily.Rsa, "MD4withRSA", "MD4", QuantumSafety.Vulnerable },
        { "1.2.840.113549.1.1.4", AlgorithmFamily.Rsa, "MD5withRSA", "MD5", QuantumSafety.Vulnerable },
        { "1.2.840.113549.1.1.5", AlgorithmFamily.Rsa, "SHA1withRSA", "SHA-1", QuantumSafety.Vulnerable },
        { "1.2.840.113549.1.1.14", AlgorithmFamily.Rsa, "SHA224withRSA", "SHA-224", QuantumSafety.Vulnerable },
        { "1.2.840.113549.1.1.11", AlgorithmFamily.Rsa, "SHA256withRSA", "SHA-256", QuantumSafety.Vulnerable },
        { "1.2.840.113549.1.1.12", AlgorithmFamily.Rsa, "SHA384withRSA", "SHA-384", QuantumSafety.Vulnerable },
        { "1.2.840.113549.1.1.13", AlgorithmFamily.Rsa, "SHA512withRSA", "SHA-512", QuantumSafety.Vulnerable },
        { "1.2.840.113549.1.1.10", AlgorithmFamily.Rsa, "RSASSA-PSS", null, QuantumSafety.Vulnerable },
        { "1.2.840.10045.4.1", AlgorithmFamily.EllipticCurve, "SHA1withECDSA", "SHA-1", QuantumSafety.Vulnerable },
        { "1.2.840.10045.4.3.1", AlgorithmFamily.EllipticCurve, "SHA224withECDSA", "SHA-224", QuantumSafety.Vulnerable },
        { "1.2.840.10045.4.3.2", AlgorithmFamily.EllipticCurve, "SHA256withECDSA", "SHA-256", QuantumSafety.Vulnerable },
        { "1.2.840.10045.4.3.3", AlgorithmFamily.EllipticCurve, "SHA384withECDSA", "SHA-384", QuantumSafety.Vulnerable },
        { "1.2.840.10045.4.3.4", AlgorithmFamily.EllipticCurve, "SHA512withECDSA", "SHA-512", QuantumSafety.Vulnerable },
        { "1.2.840.10040.4.3", AlgorithmFamily.Dsa, "SHA1withDSA", "SHA-1", QuantumSafety.Vulnerable },
        { Nist + "2", AlgorithmFamily.Dsa, "SHA256withDSA", "SHA-256", QuantumSafety.Vulnerable },
        { "1.3.101.112", AlgorithmFamily.EdDsa, "Ed25519", null, QuantumSafety.Vulnerable },
        { "1.3.101.113", AlgorithmFamily.EdDsa, "Ed448", null, QuantumSafety.Vulnerable },
        { Nist + "17", AlgorithmFamily.MlDsa, "ML-DSA-44", null, QuantumSafety.Safe },
        { Nist + "18", AlgorithmFamily.MlDsa, "ML-DSA-65", null, QuantumSafety.Safe },
        { Nist + "19", AlgorithmFamily.MlDsa, "ML-DSA-87", null, QuantumSafety.Safe },
        { Nist + "20", AlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-128s", null, QuantumSafety.Safe },
        { Nist + "21", AlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-128f", null, QuantumSafety.Safe },
        { Nist + "22", AlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-192s", null, QuantumSafety.Safe },
        { Nist + "23", AlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-192f", null, QuantumSafety.Safe },
        { Nist + "24", AlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-256s", null, QuantumSafety.Safe },
        { Nist + "25", AlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-256f", null, QuantumSafety.Safe },
        { Nist + "26", AlgorithmFamily.SlhDsa, "SLH-DSA-SHAKE-128s", null, QuantumSafety.Safe },
        { Nist + "27", AlgorithmFamily.SlhDsa, "SLH-DSA-SHAKE-128f", null, QuantumSafety.Safe },
        { Nist + "28", AlgorithmFamily.SlhDsa, "SLH-DSA-SHAKE-192s", null, QuantumSafety.Safe },
        { Nist + "29", AlgorithmFamily.SlhDsa, "SLH-DSA-SHAKE-192f", null, QuantumSafety.Safe },
        { Nist + "30", AlgorithmFamily.SlhDsa, "SLH-DSA-SHAKE-256s", null, QuantumSafety.Safe },
        { Nist + "31", AlgorithmFamily.SlhDsa, "SLH-DSA-SHAKE-256f", null, QuantumSafety.Safe },
    };
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Collections.Frozen;
using System.Globalization;

namespace QDay.Core.Algorithms;

/// <summary>Static lookup data behind <see cref="AlgorithmCatalog"/>: the OID tables, the curves and the classification.</summary>
internal static class AlgorithmTables
{
    internal const string UnrecognisedReason = "The algorithm is not recognised and needs manual review.";

    private const string Nist = "2.16.840.1.101.3.4.3.";

    internal const string RsaEncryptionOid = "1.2.840.113549.1.1.1";

    internal const string EcPublicKeyOid = "1.2.840.10045.2.1";

    internal enum KeyShape
    {
        /// <summary>The name gets the key size appended (RSA-2048); without a size it is the bare name.</summary>
        Sized,

        /// <summary>Key on a named curve; the curve comes from a second OID.</summary>
        Curve,

        /// <summary>One fixed parameter set; the parameter set is the name.</summary>
        Fixed,

        /// <summary>No parameter set (HSS/LMS, XMSS).</summary>
        Plain,
    }

    internal sealed record PublicKeyInfo(AlgorithmFamily Family, string Name, KeyShape Shape);

    internal sealed record SignatureInfo(AlgorithmFamily Family, string Name, string? Hash, string? ParameterSet);

    internal sealed record CurveInfo(string Name, int KeySizeBits, string Oid, string[] Aliases);

    internal static readonly FrozenDictionary<string, PublicKeyInfo> PublicKeys = new Dictionary<string, PublicKeyInfo>(StringComparer.Ordinal)
    {
        // RFC 8017 (RSA), RFC 3279 (DSA, DH, EC), RFC 5480 (EC), PKCS #3 (dhKeyAgreement).
        ["1.2.840.113549.1.1.1"] = new(AlgorithmFamily.Rsa, "RSA", KeyShape.Sized),
        ["1.2.840.113549.1.1.10"] = new(AlgorithmFamily.Rsa, "RSA", KeyShape.Sized),
        ["1.2.840.113549.1.1.7"] = new(AlgorithmFamily.Rsa, "RSA", KeyShape.Sized),
        ["1.2.840.10040.4.1"] = new(AlgorithmFamily.Dsa, "DSA", KeyShape.Sized),
        ["1.2.840.10046.2.1"] = new(AlgorithmFamily.DiffieHellman, "DH", KeyShape.Sized),
        ["1.2.840.113549.1.3.1"] = new(AlgorithmFamily.DiffieHellman, "DH", KeyShape.Sized),
        ["1.2.840.10045.2.1"] = new(AlgorithmFamily.EllipticCurve, "EC", KeyShape.Curve),

        // RFC 8410.
        ["1.3.101.110"] = new(AlgorithmFamily.MontgomeryDh, "X25519", KeyShape.Fixed),
        ["1.3.101.111"] = new(AlgorithmFamily.MontgomeryDh, "X448", KeyShape.Fixed),
        ["1.3.101.112"] = new(AlgorithmFamily.EdDsa, "Ed25519", KeyShape.Fixed),
        ["1.3.101.113"] = new(AlgorithmFamily.EdDsa, "Ed448", KeyShape.Fixed),

        // NIST CSOR: FIPS 203 (ML-KEM).
        ["2.16.840.1.101.3.4.4.1"] = new(AlgorithmFamily.MlKem, "ML-KEM-512", KeyShape.Fixed),
        ["2.16.840.1.101.3.4.4.2"] = new(AlgorithmFamily.MlKem, "ML-KEM-768", KeyShape.Fixed),
        ["2.16.840.1.101.3.4.4.3"] = new(AlgorithmFamily.MlKem, "ML-KEM-1024", KeyShape.Fixed),

        // NIST CSOR: FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA).
        [Nist + "17"] = new(AlgorithmFamily.MlDsa, "ML-DSA-44", KeyShape.Fixed),
        [Nist + "18"] = new(AlgorithmFamily.MlDsa, "ML-DSA-65", KeyShape.Fixed),
        [Nist + "19"] = new(AlgorithmFamily.MlDsa, "ML-DSA-87", KeyShape.Fixed),
        [Nist + "20"] = new(AlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-128s", KeyShape.Fixed),
        [Nist + "21"] = new(AlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-128f", KeyShape.Fixed),
        [Nist + "22"] = new(AlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-192s", KeyShape.Fixed),
        [Nist + "23"] = new(AlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-192f", KeyShape.Fixed),
        [Nist + "24"] = new(AlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-256s", KeyShape.Fixed),
        [Nist + "25"] = new(AlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-256f", KeyShape.Fixed),
        [Nist + "26"] = new(AlgorithmFamily.SlhDsa, "SLH-DSA-SHAKE-128s", KeyShape.Fixed),
        [Nist + "27"] = new(AlgorithmFamily.SlhDsa, "SLH-DSA-SHAKE-128f", KeyShape.Fixed),
        [Nist + "28"] = new(AlgorithmFamily.SlhDsa, "SLH-DSA-SHAKE-192s", KeyShape.Fixed),
        [Nist + "29"] = new(AlgorithmFamily.SlhDsa, "SLH-DSA-SHAKE-192f", KeyShape.Fixed),
        [Nist + "30"] = new(AlgorithmFamily.SlhDsa, "SLH-DSA-SHAKE-256s", KeyShape.Fixed),
        [Nist + "31"] = new(AlgorithmFamily.SlhDsa, "SLH-DSA-SHAKE-256f", KeyShape.Fixed),

        // RFC 8708 / RFC 9802 (stateful hash-based signatures).
        ["1.2.840.113549.1.9.16.3.17"] = new(AlgorithmFamily.Lms, "HSS-LMS", KeyShape.Plain),
        ["1.3.6.1.5.5.7.6.34"] = new(AlgorithmFamily.Xmss, "XMSS", KeyShape.Plain),
        ["1.3.6.1.5.5.7.6.35"] = new(AlgorithmFamily.Xmss, "XMSS-MT", KeyShape.Plain),
    }.ToFrozenDictionary(StringComparer.Ordinal);

    internal static readonly FrozenDictionary<string, SignatureInfo> Signatures = BuildSignatures();

    internal static readonly IReadOnlyList<CurveInfo> Curves =
    [
        new("P-256", 256, "1.2.840.10045.3.1.7", ["secp256r1", "prime256v1", "nistP256", "P256"]),
        new("P-384", 384, "1.3.132.0.34", ["secp384r1", "nistP384", "P384"]),
        new("P-521", 521, "1.3.132.0.35", ["secp521r1", "nistP521", "P521"]),
        new("P-224", 224, "1.3.132.0.33", ["secp224r1", "nistP224", "P224"]),
        new("secp256k1", 256, "1.3.132.0.10", ["P-256K", "P256K"]),
        new("brainpoolP256r1", 256, "1.3.36.3.3.2.8.1.1.7", []),
        new("brainpoolP384r1", 384, "1.3.36.3.3.2.8.1.1.11", []),
        new("brainpoolP512r1", 512, "1.3.36.3.3.2.8.1.1.13", []),
    ];

    internal static readonly FrozenDictionary<string, CurveInfo> CurvesByNameOrOid = BuildCurveLookup();

    private static readonly FrozenDictionary<string, string> HashNames = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["MD2"] = "MD2",
        ["MD4"] = "MD4",
        ["MD5"] = "MD5",
        ["SHA1"] = "SHA-1",
        ["SHA224"] = "SHA-224",
        ["SHA256"] = "SHA-256",
        ["SHA384"] = "SHA-384",
        ["SHA512"] = "SHA-512",
        ["SHA3256"] = "SHA3-256",
        ["SHA3384"] = "SHA3-384",
        ["SHA3512"] = "SHA3-512",
    }.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);

    internal static readonly FrozenDictionary<string, CryptoAlgorithm> ByName = BuildByName();

    /// <summary>The single place where an algorithm is classified.</summary>
    internal static CryptoAlgorithm Create(
        string name,
        AlgorithmFamily family,
        int? keySizeBits = null,
        string? parameterSet = null,
        string? hashAlgorithm = null,
        string? oid = null)
    {
        var (safety, reason) = Classify(family, keySizeBits);
        return new CryptoAlgorithm(name, family, safety, reason, keySizeBits, parameterSet, hashAlgorithm, oid);
    }

    internal static CryptoAlgorithm Unknown(string oid) =>
        new(oid, AlgorithmFamily.Unknown, QuantumSafety.Unknown, UnrecognisedReason, null, null, null, oid);

    internal static CryptoAlgorithm FromPublicKey(PublicKeyInfo info, int? keySizeBits, string? curveOid, string? oid)
    {
        switch (info.Shape)
        {
            case KeyShape.Sized:
                return keySizeBits is int size
                    ? Create(info.Name + "-" + Number(size), info.Family, size, null, null, oid)
                    : Create(info.Name, info.Family, null, null, null, oid);
            case KeyShape.Curve:
                if (string.IsNullOrWhiteSpace(curveOid))
                {
                    return Create(info.Name, info.Family, keySizeBits, null, null, oid);
                }

                return FromCurve(curveOid, keySizeBits, oid);
            case KeyShape.Fixed:
                return Create(info.Name, info.Family, null, info.Name, null, oid);
            default:
                return Create(info.Name, info.Family, null, null, null, oid);
        }
    }

    internal static CryptoAlgorithm FromCurve(string curveNameOrOid, int? keySizeBits, string? oid)
    {
        var key = curveNameOrOid.Trim();
        if (CurvesByNameOrOid.TryGetValue(key, out var curve))
        {
            return Create("EC-" + curve.Name, AlgorithmFamily.EllipticCurve, curve.KeySizeBits, curve.Name, null, oid);
        }

        // Every curve is quantum-vulnerable, so an unlisted one is still classified; it just keeps the caller's text.
        return Create("EC-" + key, AlgorithmFamily.EllipticCurve, keySizeBits, key, null, oid);
    }

    internal static CryptoAlgorithm FromSignature(SignatureInfo info, string? hashAlgorithm, string? oid)
    {
        // The hash is implied by the OID except for RSASSA-PSS, where the caller reads it from the parameters.
        var hash = info.Hash ?? NormaliseHash(hashAlgorithm);
        return Create(info.Name, info.Family, null, info.ParameterSet, hash, oid);
    }

    internal static string? NormaliseHash(string? hashAlgorithm)
    {
        if (string.IsNullOrWhiteSpace(hashAlgorithm))
        {
            return null;
        }

        var trimmed = hashAlgorithm.Trim();
        var key = trimmed.Replace("-", string.Empty, StringComparison.Ordinal).Replace(" ", string.Empty, StringComparison.Ordinal);
        return HashNames.TryGetValue(key, out var canonical) ? canonical : trimmed;
    }

    internal static string Number(int value) => value.ToString(CultureInfo.InvariantCulture);

    private static (QuantumSafety Safety, string Reason) Classify(AlgorithmFamily family, int? keySizeBits) => family switch
    {
        AlgorithmFamily.Rsa => (QuantumSafety.Vulnerable, "RSA is broken by Shor's algorithm on a large quantum computer."),
        AlgorithmFamily.Dsa => (QuantumSafety.Vulnerable, "DSA is broken by Shor's algorithm on a large quantum computer."),
        AlgorithmFamily.DiffieHellman => (QuantumSafety.Vulnerable, "Finite-field Diffie-Hellman is broken by Shor's algorithm on a large quantum computer."),
        AlgorithmFamily.EllipticCurve => (QuantumSafety.Vulnerable, "Elliptic-curve cryptography is broken by Shor's algorithm on a large quantum computer."),
        AlgorithmFamily.EdDsa => (QuantumSafety.Vulnerable, "EdDSA is broken by Shor's algorithm on a large quantum computer."),
        AlgorithmFamily.MontgomeryDh => (QuantumSafety.Vulnerable, "X25519 and X448 are broken by Shor's algorithm on a large quantum computer."),
        AlgorithmFamily.MlKem => (QuantumSafety.Safe, "ML-KEM is a NIST-standardised post-quantum key encapsulation mechanism."),
        AlgorithmFamily.MlDsa => (QuantumSafety.Safe, "ML-DSA is a NIST-standardised post-quantum signature scheme."),
        AlgorithmFamily.SlhDsa => (QuantumSafety.Safe, "SLH-DSA is a NIST-standardised post-quantum hash-based signature scheme."),
        AlgorithmFamily.Lms => (QuantumSafety.Safe, "LMS and HSS are hash-based signatures that resist quantum attacks."),
        AlgorithmFamily.Xmss => (QuantumSafety.Safe, "XMSS is a hash-based signature scheme that resists quantum attacks."),
        AlgorithmFamily.HybridKeyExchange => (QuantumSafety.Transitional, "A hybrid key exchange stays secure while either its classical or its post-quantum part holds."),
        AlgorithmFamily.CompositeSignature => (QuantumSafety.Transitional, "A composite signature stays secure while either its classical or its post-quantum part holds."),
        AlgorithmFamily.Aes when keySizeBits == 128 => (QuantumSafety.Weakened, "Grover's algorithm cuts the security of AES-128 to roughly 64 bits."),
        AlgorithmFamily.Aes => (QuantumSafety.Safe, "AES with a 192-bit or 256-bit key keeps enough margin against Grover's algorithm."),
        AlgorithmFamily.TripleDes => (QuantumSafety.Weakened, "Triple DES has a 64-bit block and at most 112 bits of effective key strength, which Grover's algorithm reduces further."),
        AlgorithmFamily.ChaCha20 => (QuantumSafety.Safe, "ChaCha20 uses a 256-bit key, which keeps enough margin against Grover's algorithm."),
        _ => (QuantumSafety.Unknown, UnrecognisedReason),
    };

    private static FrozenDictionary<string, SignatureInfo> BuildSignatures()
    {
        const string Pkcs1 = "1.2.840.113549.1.1.";
        const string Ecdsa = "1.2.840.10045.4.";
        var d = new Dictionary<string, SignatureInfo>(StringComparer.Ordinal)
        {
            [Pkcs1 + "2"] = new(AlgorithmFamily.Rsa, "MD2withRSA", "MD2", null),
            [Pkcs1 + "3"] = new(AlgorithmFamily.Rsa, "MD4withRSA", "MD4", null),
            [Pkcs1 + "4"] = new(AlgorithmFamily.Rsa, "MD5withRSA", "MD5", null),
            [Pkcs1 + "5"] = new(AlgorithmFamily.Rsa, "SHA1withRSA", "SHA-1", null),
            [Pkcs1 + "14"] = new(AlgorithmFamily.Rsa, "SHA224withRSA", "SHA-224", null),
            [Pkcs1 + "11"] = new(AlgorithmFamily.Rsa, "SHA256withRSA", "SHA-256", null),
            [Pkcs1 + "12"] = new(AlgorithmFamily.Rsa, "SHA384withRSA", "SHA-384", null),
            [Pkcs1 + "13"] = new(AlgorithmFamily.Rsa, "SHA512withRSA", "SHA-512", null),
            [Pkcs1 + "10"] = new(AlgorithmFamily.Rsa, "RSASSA-PSS", null, null),
            [Ecdsa + "1"] = new(AlgorithmFamily.EllipticCurve, "SHA1withECDSA", "SHA-1", null),
            [Ecdsa + "3.1"] = new(AlgorithmFamily.EllipticCurve, "SHA224withECDSA", "SHA-224", null),
            [Ecdsa + "3.2"] = new(AlgorithmFamily.EllipticCurve, "SHA256withECDSA", "SHA-256", null),
            [Ecdsa + "3.3"] = new(AlgorithmFamily.EllipticCurve, "SHA384withECDSA", "SHA-384", null),
            [Ecdsa + "3.4"] = new(AlgorithmFamily.EllipticCurve, "SHA512withECDSA", "SHA-512", null),
            ["1.2.840.10040.4.3"] = new(AlgorithmFamily.Dsa, "SHA1withDSA", "SHA-1", null),
            [Nist + "2"] = new(AlgorithmFamily.Dsa, "SHA256withDSA", "SHA-256", null),
        };

        // Pure EdDSA, ML-DSA and SLH-DSA use the same OID for the key and the signature.
        foreach (var (oid, info) in PublicKeys)
        {
            if (info.Family is AlgorithmFamily.EdDsa or AlgorithmFamily.MlDsa or AlgorithmFamily.SlhDsa)
            {
                d[oid] = new(info.Family, info.Name, null, info.Name);
            }
        }

        return d.ToFrozenDictionary(StringComparer.Ordinal);
    }

    private static FrozenDictionary<string, CurveInfo> BuildCurveLookup()
    {
        var d = new Dictionary<string, CurveInfo>(StringComparer.OrdinalIgnoreCase);
        foreach (var curve in Curves)
        {
            d[curve.Name] = curve;
            d[curve.Oid] = curve;
            foreach (var alias in curve.Aliases)
            {
                d[alias] = curve;
            }
        }

        return d.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);
    }

    private static FrozenDictionary<string, CryptoAlgorithm> BuildByName()
    {
        var d = new Dictionary<string, CryptoAlgorithm>(StringComparer.OrdinalIgnoreCase);

        // A name carries an OID only when exactly one OID in the public-key and signature tables maps to it.
        var oidsByName = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var (oid, info) in PublicKeys)
        {
            AddOid(oidsByName, info.Name, oid);
        }

        foreach (var (oid, info) in Signatures)
        {
            AddOid(oidsByName, info.Name, oid);
        }

        foreach (var info in PublicKeys.Values)
        {
            Add(d, info.Name, FromPublicKey(info, null, null, SingleOid(oidsByName, info.Name)));
        }

        foreach (var curve in Curves)
        {
            var algorithm = FromCurve(curve.Name, null, EcPublicKeyOid);
            Add(d, algorithm.Name, algorithm);
        }

        foreach (var info in Signatures.Values)
        {
            Add(d, info.Name, FromSignature(info, null, SingleOid(oidsByName, info.Name)));
        }

        // Aliases: family-level names that TLS cipher-suite and policy text use.
        Add(d, "XMSS^MT", d["XMSS-MT"]);
        Add(d, "DHE", Create("DHE", AlgorithmFamily.DiffieHellman));
        Add(d, "ECDH", d["EC"]);
        Add(d, "ECDHE", Create("ECDHE", AlgorithmFamily.EllipticCurve));
        Add(d, "ECDSA", d["EC"]);
        Add(d, "EdDSA", Create("EdDSA", AlgorithmFamily.EdDsa));
        Add(d, "AES-128", Create("AES-128", AlgorithmFamily.Aes, 128));
        Add(d, "AES-192", Create("AES-192", AlgorithmFamily.Aes, 192));
        Add(d, "AES-256", Create("AES-256", AlgorithmFamily.Aes, 256));
        Add(d, "3DES", Create("3DES", AlgorithmFamily.TripleDes, 168));
        Add(d, "ChaCha20", Create("ChaCha20", AlgorithmFamily.ChaCha20, 256));

        // TLS hybrid key-exchange groups (draft-ietf-tls-ecdhe-mlkem).
        foreach (var group in (string[])["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"])
        {
            Add(d, group, Create(group, AlgorithmFamily.HybridKeyExchange, null, group));
        }

        return d.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);
    }

    private static void Add(Dictionary<string, CryptoAlgorithm> d, string name, CryptoAlgorithm algorithm) => d.TryAdd(name, algorithm);

    private static void AddOid(Dictionary<string, HashSet<string>> oidsByName, string name, string oid)
    {
        if (!oidsByName.TryGetValue(name, out var oids))
        {
            oids = new HashSet<string>(StringComparer.Ordinal);
            oidsByName[name] = oids;
        }

        oids.Add(oid);
    }

    private static string? SingleOid(Dictionary<string, HashSet<string>> oidsByName, string name) =>
        oidsByName.TryGetValue(name, out var oids) && oids.Count == 1 ? oids.First() : null;
}

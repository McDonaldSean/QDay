// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using QDay.Core.Algorithms;

namespace QDay.Core.Tests;

public class AlgorithmLookupTests
{
    [Theory]
    [InlineData("ml-dsa-65", AlgorithmFamily.MlDsa)]
    [InlineData("ML-DSA-65", AlgorithmFamily.MlDsa)]
    [InlineData("ed25519", AlgorithmFamily.EdDsa)]
    [InlineData("sha256withrsa", AlgorithmFamily.Rsa)]
    [InlineData("ec-p-256", AlgorithmFamily.EllipticCurve)]
    [InlineData("chacha20", AlgorithmFamily.ChaCha20)]
    public void Lookup_ignores_case(string name, AlgorithmFamily family)
    {
        Assert.True(AlgorithmCatalog.TryGetByName(name, out var algorithm));
        Assert.Equal(family, algorithm.Family);
    }

    [Theory]
    [InlineData("RSA", AlgorithmFamily.Rsa, QuantumSafety.Vulnerable)]
    [InlineData("DSA", AlgorithmFamily.Dsa, QuantumSafety.Vulnerable)]
    [InlineData("DH", AlgorithmFamily.DiffieHellman, QuantumSafety.Vulnerable)]
    [InlineData("DHE", AlgorithmFamily.DiffieHellman, QuantumSafety.Vulnerable)]
    [InlineData("ECDH", AlgorithmFamily.EllipticCurve, QuantumSafety.Vulnerable)]
    [InlineData("ECDHE", AlgorithmFamily.EllipticCurve, QuantumSafety.Vulnerable)]
    [InlineData("ECDSA", AlgorithmFamily.EllipticCurve, QuantumSafety.Vulnerable)]
    [InlineData("EdDSA", AlgorithmFamily.EdDsa, QuantumSafety.Vulnerable)]
    [InlineData("AES-128", AlgorithmFamily.Aes, QuantumSafety.Weakened)]
    [InlineData("AES-192", AlgorithmFamily.Aes, QuantumSafety.Safe)]
    [InlineData("AES-256", AlgorithmFamily.Aes, QuantumSafety.Safe)]
    [InlineData("3DES", AlgorithmFamily.TripleDes, QuantumSafety.Weakened)]
    [InlineData("ChaCha20", AlgorithmFamily.ChaCha20, QuantumSafety.Safe)]
    public void Documented_aliases_resolve(string name, AlgorithmFamily family, QuantumSafety safety)
    {
        Assert.True(AlgorithmCatalog.TryGetByName(name, out var algorithm));
        Assert.Equal(family, algorithm.Family);
        Assert.Equal(safety, algorithm.Safety);
    }

    [Fact]
    public void The_key_exchange_aliases_keep_their_own_name()
    {
        Assert.True(AlgorithmCatalog.TryGetByName("DHE", out var dhe));
        Assert.True(AlgorithmCatalog.TryGetByName("ECDHE", out var ecdhe));
        Assert.Equal(["DHE", "ECDHE"], [dhe.Name, ecdhe.Name]);
    }

    [Theory]
    [InlineData("X25519MLKEM768")]
    [InlineData("SecP256r1MLKEM768")]
    [InlineData("SecP384r1MLKEM1024")]
    public void Tls_hybrid_groups_are_transitional(string group)
    {
        Assert.True(AlgorithmCatalog.TryGetByName(group, out var algorithm));
        Assert.Equal(AlgorithmFamily.HybridKeyExchange, algorithm.Family);
        Assert.Equal(QuantumSafety.Transitional, algorithm.Safety);
        Assert.Equal(group, algorithm.Name);
    }

    [Fact]
    public void Every_name_the_catalog_produces_without_a_size_can_be_looked_up()
    {
        string[] names =
        [
            "RSASSA-PSS", "Ed25519", "Ed448", "X25519", "X448", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024",
            "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-256f", "HSS-LMS", "XMSS", "XMSS-MT",
            "EC-P-256", "EC-P-384", "EC-P-521", "EC-P-224", "EC-secp256k1",
            "EC-brainpoolP256r1", "EC-brainpoolP384r1", "EC-brainpoolP512r1",
            "MD2withRSA", "MD4withRSA", "MD5withRSA", "SHA1withRSA", "SHA224withRSA", "SHA256withRSA", "SHA384withRSA", "SHA512withRSA",
            "SHA1withECDSA", "SHA224withECDSA", "SHA256withECDSA", "SHA384withECDSA", "SHA512withECDSA",
            "SHA1withDSA", "SHA256withDSA",
        ];

        foreach (var name in names)
        {
            Assert.True(AlgorithmCatalog.TryGetByName(name, out var algorithm), name);
            Assert.Equal(name, algorithm.Name);
        }
    }

    [Theory]
    [InlineData("Kyber9000")]
    [InlineData("RSA-2048")]
    public void Unknown_name_is_not_found(string name)
    {
        Assert.False(AlgorithmCatalog.TryGetByName(name, out var algorithm));
        Assert.Null(algorithm);
    }

    [Theory]
    [InlineData("")]
    [InlineData("  ")]
    [InlineData("\t\r\n")]
    public void Empty_or_white_space_name_returns_false_without_throwing(string name)
    {
        Assert.False(AlgorithmCatalog.TryGetByName(name, out var algorithm));
        Assert.Null(algorithm);
    }

    [Fact]
    public void Null_name_returns_false_without_throwing()
    {
        Assert.False(AlgorithmCatalog.TryGetByName(null, out var algorithm));
        Assert.Null(algorithm);
    }

    [Theory]
    [InlineData("XMSS^MT")]
    [InlineData("xmss^mt")]
    [InlineData("XMSS-MT")]
    public void Xmss_mt_names_resolve_to_the_same_algorithm(string name)
    {
        Assert.True(AlgorithmCatalog.TryGetByName(name, out var algorithm));
        Assert.Equal(AlgorithmFamily.Xmss, algorithm.Family);
        Assert.Equal(QuantumSafety.Safe, algorithm.Safety);
        Assert.Equal("XMSS-MT", algorithm.Name);
    }

    [Fact]
    public void Value_equality_holds_for_the_same_algorithm()
    {
        Assert.Equal(AlgorithmCatalog.Rsa(2048), AlgorithmCatalog.Rsa(2048));
        Assert.Equal(AlgorithmCatalog.Aes(256), AlgorithmCatalog.Aes(256));
        Assert.Equal(AlgorithmCatalog.EllipticCurve("P-256"), AlgorithmCatalog.EllipticCurve("secp256r1"));
        Assert.Equal(
            AlgorithmCatalog.FromPublicKeyOid("1.3.101.112"),
            AlgorithmCatalog.FromPublicKeyOid("1.3.101.112"));
        Assert.True(AlgorithmCatalog.TryGetByName("ML-DSA-65", out var a));
        Assert.True(AlgorithmCatalog.TryGetByName("ml-dsa-65", out var b));
        Assert.Equal(a, b);
        Assert.Equal(a.GetHashCode(), b.GetHashCode());
        Assert.NotEqual(AlgorithmCatalog.Rsa(2048), AlgorithmCatalog.Rsa(3072));
    }

    private const string RsaEncryption = "1.2.840.113549.1.1.1";
    private const string EcPublicKey = "1.2.840.10045.2.1";

    [Fact]
    public void Rsa_equals_the_rsa_encryption_oid_lookup_with_the_same_size()
    {
        var rsa = AlgorithmCatalog.Rsa(2048);

        Assert.Equal(RsaEncryption, rsa.Oid);
        Assert.Equal(AlgorithmCatalog.FromPublicKeyOid(RsaEncryption, 2048), rsa);
    }

    [Fact]
    public void Rsa_pss_and_oaep_keys_keep_their_own_oid()
    {
        Assert.Equal("1.2.840.113549.1.1.10", AlgorithmCatalog.FromPublicKeyOid("1.2.840.113549.1.1.10", 2048).Oid);
        Assert.Equal("1.2.840.113549.1.1.7", AlgorithmCatalog.FromPublicKeyOid("1.2.840.113549.1.1.7", 2048).Oid);
    }

    public static TheoryData<string> NamedCurves() => [.. AlgorithmTables.Curves.Select(c => c.Name)];

    [Theory]
    [MemberData(nameof(NamedCurves))]
    public void Elliptic_curve_equals_the_ec_public_key_oid_lookup_whether_given_by_name_or_oid(string curveName)
    {
        var curve = AlgorithmTables.Curves.Single(c => c.Name == curveName);
        var byOid = AlgorithmCatalog.FromPublicKeyOid(EcPublicKey, curveOid: curve.Oid);
        var byName = AlgorithmCatalog.FromPublicKeyOid(EcPublicKey, curveOid: curve.Name);

        Assert.Equal(EcPublicKey, AlgorithmCatalog.EllipticCurve(curve.Name).Oid);
        Assert.Equal(byOid, AlgorithmCatalog.EllipticCurve(curve.Name));
        Assert.Equal(byOid, AlgorithmCatalog.EllipticCurve(curve.Oid));
        Assert.Equal(byName, AlgorithmCatalog.EllipticCurve(curve.Name));
        Assert.True(AlgorithmCatalog.TryGetByName("EC-" + curve.Name, out var lookedUp));
        Assert.Equal(byOid, lookedUp);
    }

    private static Dictionary<string, HashSet<string>> OidsByName()
    {
        var map = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var (oid, info) in AlgorithmTables.PublicKeys)
        {
            map.TryAdd(info.Name, new HashSet<string>(StringComparer.Ordinal));
            map[info.Name].Add(oid);
        }

        foreach (var (oid, info) in AlgorithmTables.Signatures)
        {
            map.TryAdd(info.Name, new HashSet<string>(StringComparer.Ordinal));
            map[info.Name].Add(oid);
        }

        return map;
    }

    [Fact]
    public void A_name_that_maps_to_exactly_one_oid_equals_the_lookup_by_that_oid()
    {
        var checkedNames = 0;
        foreach (var (name, oids) in OidsByName())
        {
            Assert.True(AlgorithmCatalog.TryGetByName(name, out var byName), name);
            if (oids.Count != 1)
            {
                Assert.Null(byName.Oid);
                continue;
            }

            var oid = oids.Single();
            var isPublicKey = AlgorithmTables.PublicKeys.TryGetValue(oid, out var keyInfo) && string.Equals(keyInfo.Name, name, StringComparison.OrdinalIgnoreCase);
            var expected = isPublicKey ? AlgorithmCatalog.FromPublicKeyOid(oid) : AlgorithmCatalog.FromSignatureOid(oid);

            Assert.Equal(expected, byName);
            Assert.Equal(oid, byName.Oid);
            checkedNames++;
        }

        Assert.True(checkedNames > 40, "Expected the tables to give many names with exactly one OID.");
    }

    [Fact]
    public void Names_with_several_oids_or_none_have_no_oid()
    {
        foreach (var name in new[] { "RSA", "DH", "EdDSA", "AES-128", "AES-192", "AES-256", "3DES", "ChaCha20", "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024" })
        {
            Assert.True(AlgorithmCatalog.TryGetByName(name, out var algorithm), name);
            Assert.Null(algorithm.Oid);
        }

        Assert.Null(AlgorithmCatalog.Aes(256).Oid);
    }

    [Fact]
    public void Unknown_keeps_the_trimmed_name_and_has_no_oid_and_is_never_safe()
    {
        var algorithm = AlgorithmCatalog.Unknown("  oct-HSM ");

        Assert.Equal("oct-HSM", algorithm.Name);
        Assert.Null(algorithm.Oid);
        Assert.Equal(AlgorithmFamily.Unknown, algorithm.Family);
        Assert.Equal(QuantumSafety.Unknown, algorithm.Safety);
        Assert.False(string.IsNullOrWhiteSpace(algorithm.SafetyReason));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Unknown_refuses_a_name_without_text(string? name) =>
        Assert.ThrowsAny<ArgumentException>(() => AlgorithmCatalog.Unknown(name!));
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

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
            Assert.Null(algorithm.Oid);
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
    public void Empty_name_throws(string name) =>
        Assert.Throws<ArgumentException>(() => AlgorithmCatalog.TryGetByName(name, out _));

    [Fact]
    public void Null_name_throws() =>
        Assert.Throws<ArgumentNullException>(() => AlgorithmCatalog.TryGetByName(null!, out _));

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
}

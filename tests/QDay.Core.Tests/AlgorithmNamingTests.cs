// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Algorithms;

namespace QDay.Core.Tests;

public class AlgorithmNamingTests
{
    [Fact]
    public void Rsa_is_named_with_its_size() => Assert.Equal("RSA-2048", AlgorithmCatalog.Rsa(2048).Name);

    [Theory]
    [InlineData("P-256", "EC-P-256", 256)]
    [InlineData("secp256r1", "EC-P-256", 256)]
    [InlineData("prime256v1", "EC-P-256", 256)]
    [InlineData("nistP256", "EC-P-256", 256)]
    [InlineData("1.2.840.10045.3.1.7", "EC-P-256", 256)]
    [InlineData("p-384", "EC-P-384", 384)]
    [InlineData("secp384r1", "EC-P-384", 384)]
    [InlineData("P-521", "EC-P-521", 521)]
    [InlineData("P-224", "EC-P-224", 224)]
    [InlineData("secp256k1", "EC-secp256k1", 256)]
    [InlineData("P-256K", "EC-secp256k1", 256)]
    [InlineData("p256k", "EC-secp256k1", 256)]
    [InlineData("1.3.132.0.10", "EC-secp256k1", 256)]
    [InlineData("brainpoolP256r1", "EC-brainpoolP256r1", 256)]
    [InlineData("BRAINPOOLP384R1", "EC-brainpoolP384r1", 384)]
    [InlineData("brainpoolP512r1", "EC-brainpoolP512r1", 512)]
    public void Elliptic_curve_names_are_normalised(string input, string expectedName, int expectedBits)
    {
        var algorithm = AlgorithmCatalog.EllipticCurve(input);

        Assert.Equal(expectedName, algorithm.Name);
        Assert.Equal(expectedBits, algorithm.KeySizeBits);
        Assert.Equal(expectedName["EC-".Length..], algorithm.ParameterSet);
        Assert.Equal(QuantumSafety.Vulnerable, algorithm.Safety);
    }

    [Fact]
    public void Elliptic_curve_carries_the_ec_public_key_oid_never_the_curve_oid()
    {
        Assert.Equal("1.2.840.10045.2.1", AlgorithmCatalog.EllipticCurve("1.3.132.0.34").Oid);
        Assert.Equal("1.2.840.10045.2.1", AlgorithmCatalog.EllipticCurve("P-384").Oid);
        Assert.Equal(AlgorithmCatalog.EllipticCurve("P-384"), AlgorithmCatalog.EllipticCurve("1.3.132.0.34"));
    }

    [Fact]
    public void Unlisted_curve_is_still_vulnerable_and_keeps_its_text()
    {
        var algorithm = AlgorithmCatalog.EllipticCurve("sect163k1");

        Assert.Equal("EC-sect163k1", algorithm.Name);
        Assert.Equal(QuantumSafety.Vulnerable, algorithm.Safety);
    }

    [Theory]
    [InlineData("1.3.101.112", "Ed25519")]
    [InlineData("1.3.101.113", "Ed448")]
    [InlineData("1.3.101.110", "X25519")]
    [InlineData("1.3.101.111", "X448")]
    [InlineData("2.16.840.1.101.3.4.4.2", "ML-KEM-768")]
    [InlineData("2.16.840.1.101.3.4.3.18", "ML-DSA-65")]
    [InlineData("2.16.840.1.101.3.4.3.20", "SLH-DSA-SHA2-128s")]
    public void Fixed_algorithms_use_their_standard_names(string oid, string name)
    {
        var algorithm = AlgorithmCatalog.FromPublicKeyOid(oid);
        Assert.Equal(name, algorithm.Name);
        Assert.Equal(name, algorithm.ParameterSet);
        Assert.Equal(oid, algorithm.Oid);
    }

    [Fact]
    public void Aes_is_named_with_its_size() => Assert.Equal("AES-256", AlgorithmCatalog.Aes(256).Name);

    [Theory]
    [InlineData("1.2.840.113549.1.1.11", "SHA256withRSA")]
    [InlineData("1.2.840.10045.4.3.3", "SHA384withECDSA")]
    [InlineData("1.2.840.113549.1.1.10", "RSASSA-PSS")]
    [InlineData("2.16.840.1.101.3.4.3.2", "SHA256withDSA")]
    public void Signature_schemes_use_with_names(string oid, string name) =>
        Assert.Equal(name, AlgorithmCatalog.FromSignatureOid(oid).Name);

    [Fact]
    public void Public_key_size_goes_into_the_name()
    {
        Assert.Equal("RSA-3072", AlgorithmCatalog.FromPublicKeyOid("1.2.840.113549.1.1.1", 3072).Name);
        Assert.Equal("DSA-2048", AlgorithmCatalog.FromPublicKeyOid("1.2.840.10040.4.1", 2048).Name);
        Assert.Equal("DH-2048", AlgorithmCatalog.FromPublicKeyOid("1.2.840.10046.2.1", 2048).Name);
    }

    [Fact]
    public void Public_key_with_curve_oid_is_named_after_the_curve()
    {
        var algorithm = AlgorithmCatalog.FromPublicKeyOid("1.2.840.10045.2.1", curveOid: "1.3.132.0.34");

        Assert.Equal("EC-P-384", algorithm.Name);
        Assert.Equal(384, algorithm.KeySizeBits);
        Assert.Equal("1.2.840.10045.2.1", algorithm.Oid);
    }

    [Fact]
    public void Pss_signature_takes_its_hash_from_the_parameters()
    {
        var pss = AlgorithmCatalog.FromSignatureOid("1.2.840.113549.1.1.10", "SHA256");

        Assert.Equal("RSASSA-PSS", pss.Name);
        Assert.Equal("SHA-256", pss.HashAlgorithm);
    }

    [Fact]
    public void Implied_hash_wins_over_the_supplied_one() =>
        Assert.Equal("SHA-256", AlgorithmCatalog.FromSignatureOid("1.2.840.113549.1.1.11", "SHA-512").HashAlgorithm);
}

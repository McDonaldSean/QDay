// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Algorithms;

namespace QDay.Core.Tests;

public class AlgorithmOidTests
{
    [Theory]
    [MemberData(nameof(AlgorithmExpectations.PublicKeyOids), MemberType = typeof(AlgorithmExpectations))]
    public void Public_key_oid_resolves(string oid, AlgorithmFamily family, string name, QuantumSafety safety)
    {
        var algorithm = AlgorithmCatalog.FromPublicKeyOid(oid);

        Assert.Equal(family, algorithm.Family);
        Assert.Equal(name, algorithm.Name);
        Assert.Equal(safety, algorithm.Safety);
        Assert.Equal(oid, algorithm.Oid);
    }

    [Theory]
    [MemberData(nameof(AlgorithmExpectations.Curves), MemberType = typeof(AlgorithmExpectations))]
    public void Curve_oid_resolves_through_a_public_key(string curveOid, string curve, int bits)
    {
        var algorithm = AlgorithmCatalog.FromPublicKeyOid("1.2.840.10045.2.1", curveOid: curveOid);

        Assert.Equal(AlgorithmFamily.EllipticCurve, algorithm.Family);
        Assert.Equal("EC-" + curve, algorithm.Name);
        Assert.Equal(curve, algorithm.ParameterSet);
        Assert.Equal(bits, algorithm.KeySizeBits);
        Assert.Equal(QuantumSafety.Vulnerable, algorithm.Safety);
    }

    [Theory]
    [MemberData(nameof(AlgorithmExpectations.SignatureOids), MemberType = typeof(AlgorithmExpectations))]
    public void Signature_oid_resolves(string oid, AlgorithmFamily family, string name, string? hash, QuantumSafety safety)
    {
        var algorithm = AlgorithmCatalog.FromSignatureOid(oid);

        Assert.Equal(family, algorithm.Family);
        Assert.Equal(name, algorithm.Name);
        Assert.Equal(hash, algorithm.HashAlgorithm);
        Assert.Equal(safety, algorithm.Safety);
        Assert.Equal(oid, algorithm.Oid);
    }

    [Theory]
    [InlineData("1.2.3.4")]
    [InlineData("2.16.840.1.101.3.4.3.99")]
    [InlineData("not-an-oid")]
    public void Unrecognised_oid_is_unknown_and_does_not_throw(string oid)
    {
        var publicKey = AlgorithmCatalog.FromPublicKeyOid(oid);
        var signature = AlgorithmCatalog.FromSignatureOid(oid);

        foreach (var algorithm in new[] { publicKey, signature })
        {
            Assert.Equal(AlgorithmFamily.Unknown, algorithm.Family);
            Assert.Equal(QuantumSafety.Unknown, algorithm.Safety);
            Assert.Equal(oid, algorithm.Name);
            Assert.Equal(oid, algorithm.Oid);
        }
    }

    [Fact]
    public void Public_key_oids_are_not_signature_oids()
    {
        // rsaEncryption names a key, not a signature scheme.
        Assert.Equal(AlgorithmFamily.Unknown, AlgorithmCatalog.FromSignatureOid("1.2.840.113549.1.1.1").Family);
        Assert.Equal(AlgorithmFamily.Unknown, AlgorithmCatalog.FromPublicKeyOid("1.2.840.113549.1.1.11").Family);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Null_or_empty_oid_throws(string? oid)
    {
        Assert.ThrowsAny<ArgumentException>(() => AlgorithmCatalog.FromPublicKeyOid(oid!));
        Assert.ThrowsAny<ArgumentException>(() => AlgorithmCatalog.FromSignatureOid(oid!));
    }

    [Fact]
    public void Oid_is_trimmed() =>
        Assert.Equal("RSA", AlgorithmCatalog.FromPublicKeyOid(" 1.2.840.113549.1.1.1 ").Name);

    [Fact]
    public void Non_positive_key_size_throws() =>
        Assert.Throws<ArgumentOutOfRangeException>(() => AlgorithmCatalog.FromPublicKeyOid("1.2.840.113549.1.1.1", 0));
}

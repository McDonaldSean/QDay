// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Algorithms;

namespace QDay.Core.Tests;

public class AlgorithmClassificationTests
{
    public static TheoryData<CryptoAlgorithm, AlgorithmFamily, QuantumSafety> Algorithms { get; } = new()
    {
        { AlgorithmCatalog.Rsa(2048), AlgorithmFamily.Rsa, QuantumSafety.Vulnerable },
        { AlgorithmCatalog.Rsa(15360), AlgorithmFamily.Rsa, QuantumSafety.Vulnerable },
        { Lookup("DSA"), AlgorithmFamily.Dsa, QuantumSafety.Vulnerable },
        { Lookup("DH"), AlgorithmFamily.DiffieHellman, QuantumSafety.Vulnerable },
        { AlgorithmCatalog.EllipticCurve("P-256"), AlgorithmFamily.EllipticCurve, QuantumSafety.Vulnerable },
        { AlgorithmCatalog.EllipticCurve("brainpoolP512r1"), AlgorithmFamily.EllipticCurve, QuantumSafety.Vulnerable },
        { Lookup("Ed25519"), AlgorithmFamily.EdDsa, QuantumSafety.Vulnerable },
        { Lookup("X25519"), AlgorithmFamily.MontgomeryDh, QuantumSafety.Vulnerable },
        { Lookup("ML-KEM-768"), AlgorithmFamily.MlKem, QuantumSafety.Safe },
        { Lookup("ML-DSA-65"), AlgorithmFamily.MlDsa, QuantumSafety.Safe },
        { Lookup("SLH-DSA-SHA2-128s"), AlgorithmFamily.SlhDsa, QuantumSafety.Safe },
        { AlgorithmCatalog.FromPublicKeyOid("1.2.840.113549.1.9.16.3.17"), AlgorithmFamily.Lms, QuantumSafety.Safe },
        { AlgorithmCatalog.FromPublicKeyOid("1.3.6.1.5.5.7.6.34"), AlgorithmFamily.Xmss, QuantumSafety.Safe },
        { Lookup("X25519MLKEM768"), AlgorithmFamily.HybridKeyExchange, QuantumSafety.Transitional },
        { AlgorithmCatalog.Aes(128), AlgorithmFamily.Aes, QuantumSafety.Weakened },
        { AlgorithmCatalog.Aes(192), AlgorithmFamily.Aes, QuantumSafety.Safe },
        { AlgorithmCatalog.Aes(256), AlgorithmFamily.Aes, QuantumSafety.Safe },
        { Lookup("3DES"), AlgorithmFamily.TripleDes, QuantumSafety.Weakened },
        { Lookup("ChaCha20"), AlgorithmFamily.ChaCha20, QuantumSafety.Safe },
        { AlgorithmCatalog.FromPublicKeyOid("1.2.3.4.5"), AlgorithmFamily.Unknown, QuantumSafety.Unknown },
    };

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Classification_follows_the_family_table(CryptoAlgorithm algorithm, AlgorithmFamily family, QuantumSafety safety)
    {
        Assert.Equal(family, algorithm.Family);
        Assert.Equal(safety, algorithm.Safety);
        Assert.False(string.IsNullOrWhiteSpace(algorithm.SafetyReason));
    }

    [Theory]
    [InlineData(128)]
    [InlineData(192)]
    [InlineData(256)]
    public void Aes_sets_key_size_and_name(int bits)
    {
        var aes = AlgorithmCatalog.Aes(bits);
        Assert.Equal(bits, aes.KeySizeBits);
        Assert.Equal($"AES-{bits}", aes.Name);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(64)]
    [InlineData(512)]
    public void Aes_rejects_other_sizes(int bits) =>
        Assert.Throws<ArgumentOutOfRangeException>(() => AlgorithmCatalog.Aes(bits));

    [Fact]
    public void Rsa_rejects_non_positive_size() =>
        Assert.Throws<ArgumentOutOfRangeException>(() => AlgorithmCatalog.Rsa(0));

    private static CryptoAlgorithm Lookup(string name)
    {
        Assert.True(AlgorithmCatalog.TryGetByName(name, out var algorithm));
        return algorithm;
    }
}

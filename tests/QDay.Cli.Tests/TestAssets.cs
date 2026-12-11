// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Algorithms;
using QDay.Core.Model;

namespace QDay.Cli.Tests;

/// <summary>Assets and skipped resources built by hand, the way the tests of QDay.Core build them.</summary>
internal static class TestAssets
{
    public static CryptoAlgorithm Named(string name)
    {
        Assert.True(AlgorithmCatalog.TryGetByName(name, out var algorithm), name);
        return algorithm;
    }

    public static AlgorithmUse Use(CryptoAlgorithm algorithm, AlgorithmRole role) => new() { Algorithm = algorithm, Role = role };

    public static CryptoAsset Key(string id, string name, params AlgorithmUse[] uses) => new()
    {
        Id = id,
        Kind = CryptoAssetKind.Key,
        Name = name,
        Location = new AssetLocation { ProviderId = "fake", ResourceId = "/fake/" + id, ResourceType = "fake/keys" },
        Algorithms = uses,
    };

    /// <summary>A key with a post-quantum algorithm only: it is safe and has no finding.</summary>
    public static CryptoAsset Safe(string id = "safe-1", string name = "safe-key") =>
        Key(id, name, Use(Named("ML-DSA-65"), AlgorithmRole.PublicKey));

    /// <summary>An RSA-2048 key that wraps keys: one finding, score 70, priority high.</summary>
    public static CryptoAsset Vulnerable(string id = "vulnerable-1", string name = "wrapping-key") =>
        Key(id, name, Use(AlgorithmCatalog.Rsa(2048), AlgorithmRole.KeyWrap));

    /// <summary>A key with an algorithm that is not recognised: one finding, score 30, priority low.</summary>
    public static CryptoAsset Unknown(string id = "unknown-1", string name = "odd-key") =>
        Key(id, name, Use(AlgorithmCatalog.FromPublicKeyOid("1.2.3.4.5"), AlgorithmRole.PublicKey));

    /// <summary>A certificate authority with an RSA-2048 key, valid until 2040: one finding, score 80, priority critical.</summary>
    public static CryptoAsset RootCertificate(string id = "root-1", string name = "root-ca") =>
        Certificate(id, name, new DateTimeOffset(2040, 1, 1, 0, 0, 0, TimeSpan.Zero), isCertificateAuthority: true, Use(AlgorithmCatalog.Rsa(2048), AlgorithmRole.PublicKey), Use(Named("ML-DSA-65"), AlgorithmRole.Signature));

    /// <summary>A certificate with a post-quantum key and an RSA signature: the finding is about the signature, the verdict about the whole asset is Vulnerable.</summary>
    public static CryptoAsset PostQuantumKeyClassicalSignature(string id = "mixed-1", string name = "mixed-cert") =>
        Certificate(id, name, new DateTimeOffset(2027, 3, 4, 0, 0, 0, TimeSpan.Zero), isCertificateAuthority: false, Use(Named("ML-DSA-65"), AlgorithmRole.PublicKey), Use(AlgorithmCatalog.FromSignatureOid("1.2.840.113549.1.1.11"), AlgorithmRole.Signature));

    public static CryptoAsset Certificate(string id, string name, DateTimeOffset notAfter, bool isCertificateAuthority, params AlgorithmUse[] uses) => new()
    {
        Id = id,
        Kind = CryptoAssetKind.Certificate,
        Name = name,
        Location = new AssetLocation { ProviderId = "fake", ResourceId = "/fake/" + id, ResourceType = "fake/certificates" },
        Algorithms = uses,
        Certificate = new CertificateDetails
        {
            Subject = "CN=" + name,
            Issuer = "CN=issuer",
            SerialNumber = "01",
            Sha256Thumbprint = "AA",
            Sha1Thumbprint = "BB",
            NotBefore = new DateTimeOffset(2024, 1, 1, 0, 0, 0, TimeSpan.Zero),
            NotAfter = notAfter,
            IsCertificateAuthority = isCertificateAuthority,
            IsSelfIssued = false,
        },
    };

    public static SkippedResource Skipped(string id, SkipReason reason = SkipReason.Forbidden, string? errorCode = null, string type = "fake/keys") => new()
    {
        ProviderName = "fake",
        ResourceId = id,
        ResourceType = type,
        Reason = reason,
        ErrorCode = errorCode,
    };

    public static UnresolvedTarget Unresolved(string id, SkipReason reason = SkipReason.NotFound, string? errorCode = null) => new()
    {
        ProviderName = "fake",
        Kind = "subscription",
        Id = id,
        Reason = reason,
        ErrorCode = errorCode,
    };
}

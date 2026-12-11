// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Algorithms;
using QDay.Core.Model;

namespace QDay.Azure.Tests;

/// <summary>
/// What <see cref="ScannedCertificate"/> and <see cref="ScannedKey"/> say about one item: the verdict, the score and the priority.
/// </summary>
public class KeyVaultAllCertificatesTests
{
    [Fact]
    public void The_verdict_of_a_scanned_certificate_comes_from_its_algorithms_and_never_from_its_findings()
    {
        var safe = CryptoAssetOf(QuantumSafety.Safe, QuantumSafety.Safe);
        var vulnerable = CryptoAssetOf(QuantumSafety.Safe, QuantumSafety.Vulnerable);
        var oneFinding = new Finding
        {
            Id = "f-1",
            RuleId = "QDAY1001",
            Title = "title",
            Description = "description",
            AssetId = "asset-1",
            Algorithm = vulnerable.Algorithms[1],
            Safety = QuantumSafety.Vulnerable,
            Exposure = ExposureType.Authentication,
            Remediability = Remediability.CustomerControlled,
            Score = 50,
            Priority = FindingPriority.Medium,
            Factors = [],
        };

        // No finding, but not safe: a priority that filtered every finding away would not make it safe.
        var withoutFindings = new ScannedCertificate { Asset = vulnerable, Findings = [] };
        Assert.Equal(QuantumSafety.Vulnerable, withoutFindings.Safety);
        Assert.False(withoutFindings.IsQuantumSafe);
        Assert.Equal(0, withoutFindings.Score);
        Assert.Null(withoutFindings.Priority);

        // A finding, but safe: the finding does not change the verdict.
        var withFinding = new ScannedCertificate { Asset = safe, Findings = [oneFinding] };
        Assert.Equal(QuantumSafety.Safe, withFinding.Safety);
        Assert.True(withFinding.IsQuantumSafe);
        Assert.Equal(50, withFinding.Score);
        Assert.Equal(FindingPriority.Medium, withFinding.Priority);
    }

    [Fact]
    public void Priority_is_null_without_a_finding_and_the_highest_priority_otherwise()
    {
        var asset = CryptoAssetOf(QuantumSafety.Safe, QuantumSafety.Vulnerable);
        var key = asset with { Id = "key-1", Name = "key-1", Kind = CryptoAssetKind.Key };
        Finding[] findings = [FindingOf(asset, 30, FindingPriority.Low), FindingOf(asset, 80, FindingPriority.High), FindingOf(asset, 50, FindingPriority.Medium)];

        Assert.Null(new ScannedCertificate { Asset = asset, Findings = [] }.Priority);
        Assert.Null(new ScannedKey { Asset = key, Findings = [] }.Priority);
        Assert.Equal(FindingPriority.High, new ScannedCertificate { Asset = asset, Findings = findings }.Priority);
        Assert.Equal(FindingPriority.High, new ScannedKey { Asset = key, Findings = findings }.Priority);
        Assert.Equal(80, new ScannedKey { Asset = key, Findings = findings }.Score);
    }

    private static Finding FindingOf(CryptoAsset asset, int score, FindingPriority priority) => new()
    {
        Id = "f-" + score,
        RuleId = "QDAY1001",
        Title = "title",
        Description = "description",
        AssetId = asset.Id,
        Algorithm = asset.Algorithms[1],
        Safety = QuantumSafety.Vulnerable,
        Exposure = ExposureType.Authentication,
        Remediability = Remediability.CustomerControlled,
        Score = score,
        Priority = priority,
        Factors = [],
    };

    private static CryptoAsset CryptoAssetOf(QuantumSafety key, QuantumSafety signature)
    {
        static AlgorithmUse Use(QuantumSafety safety, AlgorithmRole role) => new()
        {
            Algorithm = safety == QuantumSafety.Safe ? AlgorithmCatalog.FromPublicKeyOid(SyntheticCertificates.MlDsa65) : AlgorithmCatalog.Rsa(2048),
            Role = role,
        };

        return new CryptoAsset
        {
            Id = "asset-1",
            Kind = CryptoAssetKind.Certificate,
            Name = "asset-1",
            Location = AssetLocation.Local("asset-1"),
            Algorithms = [Use(key, AlgorithmRole.PublicKey), Use(signature, AlgorithmRole.Signature)],
        };
    }
}

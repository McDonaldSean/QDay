// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Algorithms;
using QDay.Core.Model;

namespace QDay.Azure.Tests;

/// <summary>
/// <see cref="AzureKeyVaultScanner.GetCertificatesAsync(AzureKeyVault, CancellationToken)"/>: every certificate of a vault with its verdict, and the shortcut that leaves out
/// the certificates without a finding. A vault that the recorded fixtures do not have is served through an override, on a vault host of its own: the Key Vault client
/// keeps the challenge it got for the whole process, so a host that two tests share would make them depend on the order they ran in.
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
        Assert.Equal((0, FindingPriority.Info), (withoutFindings.Score, withoutFindings.Priority));

        // A finding, but safe: the finding does not change the verdict.
        var withFinding = new ScannedCertificate { Asset = safe, Findings = [oneFinding] };
        Assert.Equal(QuantumSafety.Safe, withFinding.Safety);
        Assert.True(withFinding.IsQuantumSafe);
        Assert.Equal((50, FindingPriority.Medium), (withFinding.Score, withFinding.Priority));
    }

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

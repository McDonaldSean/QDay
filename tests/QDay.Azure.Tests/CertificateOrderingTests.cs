// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Azure.Internal;
using QDay.Core.Algorithms;
using QDay.Core.Model;

namespace QDay.Azure.Tests;

public class CertificateOrderingTests
{
    [Fact]
    public void Certificates_are_ordered_by_score_highest_first_then_by_name_in_ordinal_order()
    {
        var ordered = CertificateOrdering.OrderCertificates(
        [
            new ScannedCertificate { Asset = AssetOf("b"), Findings = [FindingOf("QDAY1001", 50)] },
            new ScannedCertificate { Asset = AssetOf("a"), Findings = [FindingOf("QDAY1001", 50)] },
            new ScannedCertificate { Asset = AssetOf("B"), Findings = [FindingOf("QDAY1001", 50)] },
            new ScannedCertificate { Asset = AssetOf("z"), Findings = [FindingOf("QDAY1001", 90)] },
            new ScannedCertificate { Asset = AssetOf("none"), Findings = [] },
        ]);

        Assert.Equal(["z", "B", "a", "b", "none"], ordered.Select(certificate => certificate.Asset.Name));
    }

    [Fact]
    public void Keys_are_ordered_by_score_highest_first_then_by_name_in_ordinal_order()
    {
        var ordered = CertificateOrdering.OrderKeys(
        [
            new ScannedKey { Asset = AssetOf("b"), Findings = [FindingOf("QDAY1001", 50)] },
            new ScannedKey { Asset = AssetOf("a"), Findings = [FindingOf("QDAY1001", 50)] },
            new ScannedKey { Asset = AssetOf("B"), Findings = [FindingOf("QDAY1001", 50)] },
            new ScannedKey { Asset = AssetOf("z"), Findings = [FindingOf("QDAY1001", 90)] },
        ]);

        Assert.Equal(["z", "B", "a", "b"], ordered.Select(key => key.Asset.Name));
    }

    [Fact]
    public void Findings_are_ordered_by_score_highest_first_then_by_rule_id_in_ordinal_order()
    {
        var ordered = CertificateOrdering.OrderFindings(
        [
            FindingOf("QDAY1003", 50),
            FindingOf("QDAY1002", 50),
            FindingOf("QDAY1010", 90),
            FindingOf("QDAY1001", 10),
        ]);

        Assert.Equal(["QDAY1010", "QDAY1002", "QDAY1003", "QDAY1001"], ordered.Select(finding => finding.RuleId));
    }

    private static CryptoAsset AssetOf(string name) => new()
    {
        Id = name,
        Kind = CryptoAssetKind.Key,
        Name = name,
        Location = AssetLocation.Local(name),
        Algorithms = [new AlgorithmUse { Algorithm = AlgorithmCatalog.Rsa(2048), Role = AlgorithmRole.PublicKey }],
    };

    private static Finding FindingOf(string ruleId, int score) => new()
    {
        Id = ruleId + "-" + score,
        RuleId = ruleId,
        Title = "title",
        Description = "description",
        AssetId = "asset",
        Algorithm = new AlgorithmUse { Algorithm = AlgorithmCatalog.Rsa(2048), Role = AlgorithmRole.PublicKey },
        Safety = QuantumSafety.Vulnerable,
        Exposure = ExposureType.Authentication,
        Remediability = Remediability.CustomerControlled,
        Score = score,
        Priority = FindingPriority.Medium,
        Factors = [],
    };
}

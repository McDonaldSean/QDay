// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Azure.Internal;
using QDay.Core.Certificates;
using QDay.Core.Model;
using QDay.Core.Scoring;

namespace QDay.Azure.Tests;

/// <summary>
/// The two orderings of a scan result, with data in which the order matters. The recorded vault cannot show them: the evaluator gives one finding
/// per certificate and the recorded names are already in order.
/// </summary>
public class CertificateOrderingTests
{
    private static readonly Finding BaseFinding = CreateBaseFinding();

    private static Finding CreateBaseFinding()
    {
        var location = new AssetLocation { ProviderId = "azure", ResourceId = "https://kv-qday-main.vault.azure.net/certificates/rsa2048-leaf", ResourceType = "Microsoft.KeyVault/vaults/certificates" };
        var asset = CertificateInspector.Inspect(CertificateFixtures.Cer("rsa2048-leaf"), location, "rsa2048-leaf");
        return new FindingEvaluator(timeProvider: FixedTimeProvider.Start2027).Evaluate(asset)[0];
    }

    private static Finding FindingOf(string ruleId, int score) => BaseFinding with { RuleId = ruleId, Score = score };

    private static VulnerableCertificate CertificateOf(string name, params Finding[] findings)
    {
        var location = new AssetLocation { ProviderId = "azure", ResourceId = "https://kv-qday-main.vault.azure.net/certificates/" + name, ResourceType = "Microsoft.KeyVault/vaults/certificates" };
        var asset = CertificateInspector.Inspect(CertificateFixtures.Cer("rsa2048-leaf"), location, name);
        return new VulnerableCertificate { Asset = asset, Findings = findings };
    }

    [Fact]
    public void The_findings_are_ordered_by_score_descending_then_by_rule_ID()
    {
        Finding[] findings =
        [
            FindingOf("QDAY1003", 40),
            FindingOf("QDAY1002", 70),
            FindingOf("QDAY1001", 40),
            FindingOf("QDAY1004", 70),
            FindingOf("QDAY1010", 40),
            FindingOf("QDAY1000", 10),
        ];

        var ordered = CertificateOrdering.OrderFindings(findings);

        Assert.Equal(["QDAY1002", "QDAY1004", "QDAY1001", "QDAY1003", "QDAY1010", "QDAY1000"], ordered.Select(finding => finding.RuleId));
    }

    [Fact]
    public void The_rule_ID_tie_break_is_ordinal()
    {
        var ordered = CertificateOrdering.OrderFindings([FindingOf("qday1", 50), FindingOf("QDAY2", 50), FindingOf("QDAY1", 50)]);

        Assert.Equal(["QDAY1", "QDAY2", "qday1"], ordered.Select(finding => finding.RuleId));
    }

    [Fact]
    public void The_certificates_are_ordered_by_score_descending_then_by_name()
    {
        var certificates = new[]
        {
            CertificateOf("zulu", FindingOf("QDAY1001", 50)),
            CertificateOf("alpha", FindingOf("QDAY1001", 20)),
            CertificateOf("mike", FindingOf("QDAY1001", 80)),
            CertificateOf("bravo", FindingOf("QDAY1001", 50)),
            CertificateOf("Zulu", FindingOf("QDAY1001", 50)),
            CertificateOf("charlie", FindingOf("QDAY1001", 20), FindingOf("QDAY1002", 65)),
        };

        var ordered = CertificateOrdering.OrderCertificates(certificates);

        // Ordinal: an upper-case letter sorts before a lower-case one. The score of a certificate is its highest finding.
        Assert.Equal(["mike", "charlie", "Zulu", "bravo", "zulu", "alpha"], ordered.Select(certificate => certificate.Asset.Name));
    }

    [Fact]
    public void Both_orderings_return_a_new_list_and_leave_the_input_alone()
    {
        Finding[] findings = [FindingOf("QDAY1002", 10), FindingOf("QDAY1001", 90)];

        var ordered = CertificateOrdering.OrderFindings(findings);

        Assert.Equal(["QDAY1002", "QDAY1001"], findings.Select(finding => finding.RuleId));
        Assert.Equal(["QDAY1001", "QDAY1002"], ordered.Select(finding => finding.RuleId));
    }

    [Fact]
    public void Null_is_refused()
    {
        Assert.Throws<ArgumentNullException>(() => CertificateOrdering.OrderFindings(null!));
        Assert.Throws<ArgumentNullException>(() => CertificateOrdering.OrderCertificates(null!));
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Algorithms;
using QDay.Core.Model;
using QDay.Core.Scoring;

namespace QDay.Core.Tests;

public class FindingRulesTests
{
    public static TheoryData<string, string, string, QuantumSafety> Expected => new()
    {
        { "QDAY1001", "QuantumVulnerableCertificateKey", "Quantum-vulnerable certificate key", QuantumSafety.Vulnerable },
        { "QDAY1002", "QuantumVulnerableCertificateSignature", "Quantum-vulnerable certificate signature", QuantumSafety.Vulnerable },
        { "QDAY1003", "UnrecognisedCertificateAlgorithm", "Unrecognised certificate algorithm", QuantumSafety.Unknown },
        { "QDAY1004", "HybridCertificateAlgorithm", "Hybrid certificate algorithm", QuantumSafety.Transitional },
        { "QDAY2001", "QuantumVulnerableAlgorithm", "Quantum-vulnerable algorithm", QuantumSafety.Vulnerable },
        { "QDAY2002", "WeakenedAlgorithm", "Weakened algorithm", QuantumSafety.Weakened },
        { "QDAY2003", "UnrecognisedAlgorithm", "Unrecognised algorithm", QuantumSafety.Unknown },
        { "QDAY2004", "HybridAlgorithm", "Hybrid algorithm", QuantumSafety.Transitional },
    };

    [Theory]
    [MemberData(nameof(Expected))]
    public void Each_rule_has_its_id_name_title_and_safety(string id, string name, string title, QuantumSafety safety)
    {
        var rule = FindingRules.Find(id);

        Assert.NotNull(rule);
        Assert.Equal(id, rule.Id);
        Assert.Equal(name, rule.Name);
        Assert.Equal(title, rule.Title);
        Assert.Equal(safety, rule.Safety);
    }

    [Fact]
    public void The_named_properties_are_the_rules_of_the_catalog_in_order()
    {
        Assert.Collection(
            FindingRules.All,
            r => Assert.Same(FindingRules.VulnerableCertificateKey, r),
            r => Assert.Same(FindingRules.VulnerableCertificateSignature, r),
            r => Assert.Same(FindingRules.UnrecognisedCertificateAlgorithm, r),
            r => Assert.Same(FindingRules.HybridCertificateAlgorithm, r),
            r => Assert.Same(FindingRules.VulnerableAlgorithm, r),
            r => Assert.Same(FindingRules.WeakenedAlgorithm, r),
            r => Assert.Same(FindingRules.UnrecognisedAlgorithm, r),
            r => Assert.Same(FindingRules.HybridAlgorithm, r));
        Assert.Equal("QDAY1001", FindingRules.VulnerableCertificateKey.Id);
        Assert.Equal("QDAY2004", FindingRules.HybridAlgorithm.Id);
    }

    [Fact]
    public void Every_description_and_guidance_is_a_sentence_that_ends_with_a_full_stop()
    {
        foreach (var rule in FindingRules.All)
        {
            Assert.False(string.IsNullOrWhiteSpace(rule.Description), rule.Id);
            Assert.False(string.IsNullOrWhiteSpace(rule.Guidance), rule.Id);
            Assert.EndsWith(".", rule.Description, StringComparison.Ordinal);
            Assert.EndsWith(".", rule.Guidance, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void The_texts_of_the_catalog_are_as_published()
    {
        Assert.StartsWith("The public key of the certificate uses an algorithm that a large quantum computer can break.", FindingRules.VulnerableCertificateKey.Description, StringComparison.Ordinal);
        Assert.StartsWith("Plan to replace the certificate with one whose key uses a post-quantum algorithm", FindingRules.VulnerableCertificateKey.Guidance, StringComparison.Ordinal);
        Assert.StartsWith("The issuer signed the certificate with an algorithm", FindingRules.VulnerableCertificateSignature.Description, StringComparison.Ordinal);
        Assert.StartsWith("The signature comes from the issuing certificate authority.", FindingRules.VulnerableCertificateSignature.Guidance, StringComparison.Ordinal);
        Assert.Equal("Move to AES-256 or another cipher with a 256-bit key.", FindingRules.WeakenedAlgorithm.Guidance);
        Assert.Equal("The asset uses an algorithm that the scanner does not recognise, so its quantum safety is unknown.", FindingRules.UnrecognisedAlgorithm.Description);
        Assert.Equal(FindingRules.UnrecognisedCertificateAlgorithm.Guidance, FindingRules.UnrecognisedAlgorithm.Guidance);
        Assert.Equal(FindingRules.HybridCertificateAlgorithm.Guidance, FindingRules.HybridAlgorithm.Guidance);
        Assert.Equal("Review the algorithm by hand. Treat it as vulnerable until it is shown to resist quantum attacks.", FindingRules.UnrecognisedAlgorithm.Guidance);
    }

    [Fact]
    public void All_is_in_ascending_ordinal_order_of_id_holds_no_null_and_eight_distinct_ids_and_names()
    {
        var all = FindingRules.All;

        Assert.Equal(8, all.Count);
        Assert.All(all, Assert.NotNull);
        var ids = all.Select(r => r.Id).ToArray();
        Assert.Equal(ids.Order(StringComparer.Ordinal), ids);
        Assert.Equal(8, ids.Distinct(StringComparer.Ordinal).Count());
        Assert.Equal(8, all.Select(r => r.Name).Distinct(StringComparer.Ordinal).Count());
    }

    [Fact]
    public void All_is_not_an_array_and_cannot_be_changed_through_a_list()
    {
        Assert.False(FindingRules.All is Array);
        var list = FindingRules.All as IList<FindingRule>;
        Assert.True(list is null || list.IsReadOnly);
        if (list is not null)
        {
            Assert.Throws<NotSupportedException>(() => list[0] = FindingRules.HybridAlgorithm);
        }

        Assert.Same(FindingRules.All, FindingRules.All);
    }

    [Theory]
    [MemberData(nameof(Expected))]
    public void Find_gives_the_rule_of_each_id(string id, string name, string title, QuantumSafety safety)
    {
        var rule = FindingRules.Find(id);

        Assert.NotNull(rule);
        Assert.Contains(rule, FindingRules.All);
        Assert.Equal(name, rule.Name);
        Assert.Equal(title, rule.Title);
        Assert.Equal(safety, rule.Safety);
    }

    [Theory]
    [InlineData("qday1001")]
    [InlineData("Qday1001")]
    [InlineData("QDAY1009")]
    [InlineData("QDAY1001 ")]
    [InlineData("")]
    [InlineData(null)]
    public void Find_gives_null_for_another_casing_an_unknown_null_or_empty_id(string? id)
    {
        Assert.Null(FindingRules.Find(id));
    }

    // The evaluator takes the ID and the title of every finding from the catalog.

    private static AlgorithmUse Use(CryptoAlgorithm algorithm, AlgorithmRole role) => new() { Algorithm = algorithm, Role = role };

    private static CryptoAlgorithm Named(string name)
    {
        Assert.True(AlgorithmCatalog.TryGetByName(name, out var algorithm), name);
        return algorithm;
    }

    private static CryptoAsset Certificate(string id, CryptoAlgorithm key, CryptoAlgorithm signature) => new()
    {
        Id = id,
        Kind = CryptoAssetKind.Certificate,
        Name = "name of " + id,
        Location = AssetLocation.Local(id),
        Algorithms = [Use(key, AlgorithmRole.PublicKey), Use(signature, AlgorithmRole.Signature)],
        Certificate = new CertificateDetails
        {
            Subject = "CN=" + id,
            Issuer = "CN=issuer",
            SerialNumber = "01",
            Sha256Thumbprint = "AA",
            Sha1Thumbprint = "BB",
            NotBefore = new DateTimeOffset(2024, 1, 1, 0, 0, 0, TimeSpan.Zero),
            NotAfter = new DateTimeOffset(2028, 1, 1, 0, 0, 0, TimeSpan.Zero),
            IsCertificateAuthority = false,
            IsSelfIssued = false,
        },
    };

    private static CryptoAsset Generic(string id, CryptoAlgorithm algorithm, AlgorithmRole role) => new()
    {
        Id = id,
        Kind = CryptoAssetKind.Key,
        Name = "name of " + id,
        Location = AssetLocation.Local(id),
        Algorithms = [Use(algorithm, role)],
    };

    [Fact]
    public void Every_finding_of_the_evaluator_has_a_rule_the_catalog_knows_and_a_title_made_of_the_rule_title_and_the_asset_name()
    {
        var safe = Named("ML-DSA-65");
        var rsa = AlgorithmCatalog.Rsa(2048);
        var unknown = AlgorithmCatalog.FromPublicKeyOid("1.2.3.4.5");
        var hybrid = Named("X25519MLKEM768");
        CryptoAsset[] assets =
        [
            Certificate("c1", rsa, rsa),
            Certificate("c2", safe, rsa),
            Certificate("c3", unknown, safe),
            Certificate("c4", hybrid, safe),
            Generic("g1", rsa, AlgorithmRole.KeyExchange),
            Generic("g2", AlgorithmCatalog.Aes(128), AlgorithmRole.Encryption),
            Generic("g3", unknown, AlgorithmRole.Encryption),
            Generic("g4", hybrid, AlgorithmRole.KeyExchange),
        ];
        var expectedRules = new[]
        {
            FindingRules.VulnerableCertificateKey, FindingRules.VulnerableCertificateSignature, FindingRules.UnrecognisedCertificateAlgorithm,
            FindingRules.HybridCertificateAlgorithm, FindingRules.VulnerableAlgorithm, FindingRules.WeakenedAlgorithm,
            FindingRules.UnrecognisedAlgorithm, FindingRules.HybridAlgorithm,
        };
        var evaluator = new FindingEvaluator(timeProvider: new FixedTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero)));

        for (var i = 0; i < assets.Length; i++)
        {
            var finding = Assert.Single(evaluator.Evaluate(assets[i]));
            var rule = FindingRules.Find(finding.RuleId);

            Assert.NotNull(rule);
            Assert.Same(expectedRules[i], rule);
            Assert.Equal(rule.Title + ": " + assets[i].Name, finding.Title);
            Assert.Equal(rule.Safety, finding.Safety);
            Assert.StartsWith(rule.Id + "/" + assets[i].Id, finding.Id, StringComparison.Ordinal);
        }
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Algorithms;
using QDay.Core.Model;
using QDay.Core.Scoring;

namespace QDay.Core.Tests;

public class FindingIdTests
{
    private static CryptoAsset Key(params AlgorithmUse[] uses) => new()
    {
        Id = "a",
        Kind = CryptoAssetKind.Key,
        Name = "my-key",
        Location = AssetLocation.Local("a"),
        Algorithms = uses,
    };

    private static AlgorithmUse Use(CryptoAlgorithm algorithm, AlgorithmRole role) =>
        new() { Algorithm = algorithm, Role = role };

    [Fact]
    public void A_role_used_once_per_rule_still_names_the_algorithm_in_the_id()
    {
        var findings = new FindingEvaluator().Evaluate(Key(
            Use(AlgorithmCatalog.Rsa(2048), AlgorithmRole.PublicKey),
            Use(AlgorithmCatalog.Aes(128), AlgorithmRole.Encryption)));

        Assert.Equal(["QDAY2001/a/PublicKey/RSA-2048", "QDAY2002/a/Encryption/AES-128"], findings.Select(f => f.Id));
    }

    [Fact]
    public void An_id_does_not_change_when_other_uses_are_added_to_the_asset()
    {
        var rsa = Use(AlgorithmCatalog.Rsa(2048), AlgorithmRole.KeyExchange);

        var alone = new FindingEvaluator().Evaluate(Key(rsa));
        var withOthers = new FindingEvaluator().Evaluate(Key(
            Use(AlgorithmCatalog.Rsa(3072), AlgorithmRole.KeyExchange),
            rsa,
            Use(AlgorithmCatalog.Aes(128), AlgorithmRole.KeyExchange)));

        Assert.Equal("QDAY2001/a/KeyExchange/RSA-2048", Assert.Single(alone).Id);
        Assert.Contains("QDAY2001/a/KeyExchange/RSA-2048", withOthers.Select(f => f.Id));
    }

    [Fact]
    public void Two_vulnerable_uses_with_the_same_role_get_distinct_ids_that_name_the_algorithm()
    {
        var findings = new FindingEvaluator().Evaluate(Key(
            Use(AlgorithmCatalog.Rsa(2048), AlgorithmRole.PublicKey),
            Use(AlgorithmCatalog.Rsa(3072), AlgorithmRole.PublicKey)));

        Assert.Equal(["QDAY2001/a/PublicKey/RSA-2048", "QDAY2001/a/PublicKey/RSA-3072"], findings.Select(f => f.Id));
    }

    [Fact]
    public void The_same_role_under_different_rules_gets_distinct_ids()
    {
        var findings = new FindingEvaluator().Evaluate(Key(
            Use(AlgorithmCatalog.Rsa(2048), AlgorithmRole.Encryption),
            Use(AlgorithmCatalog.Aes(128), AlgorithmRole.Encryption)));

        Assert.Equal(["QDAY2001/a/Encryption/RSA-2048", "QDAY2002/a/Encryption/AES-128"], findings.Select(f => f.Id));
    }

    [Fact]
    public void The_same_role_and_algorithm_listed_twice_give_one_finding_and_keep_the_first()
    {
        var first = Use(AlgorithmCatalog.Rsa(2048), AlgorithmRole.PublicKey);
        var second = Use(AlgorithmCatalog.Rsa(2048), AlgorithmRole.PublicKey);

        var findings = new FindingEvaluator().Evaluate(Key(first, second, first));

        var finding = Assert.Single(findings);
        Assert.Equal("QDAY2001/a/PublicKey/RSA-2048", finding.Id);
        Assert.Same(first, finding.Algorithm);
    }

    [Fact]
    public void The_same_algorithm_in_two_roles_gives_two_findings()
    {
        var findings = new FindingEvaluator().Evaluate(Key(
            Use(AlgorithmCatalog.Rsa(2048), AlgorithmRole.PublicKey),
            Use(AlgorithmCatalog.Rsa(2048), AlgorithmRole.Signature)));

        Assert.Equal(["QDAY2001/a/PublicKey/RSA-2048", "QDAY2001/a/Signature/RSA-2048"], findings.Select(f => f.Id));
    }
}

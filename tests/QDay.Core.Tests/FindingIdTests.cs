// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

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
    public void A_role_used_once_per_rule_keeps_the_short_id()
    {
        var findings = new FindingEvaluator().Evaluate(Key(
            Use(AlgorithmCatalog.Rsa(2048), AlgorithmRole.PublicKey),
            Use(AlgorithmCatalog.Aes(128), AlgorithmRole.Encryption)));

        Assert.Equal(["QDAY2001/a/PublicKey", "QDAY2002/a/Encryption"], findings.Select(f => f.Id));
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
    public void The_same_role_under_different_rules_does_not_need_the_algorithm_name()
    {
        var findings = new FindingEvaluator().Evaluate(Key(
            Use(AlgorithmCatalog.Rsa(2048), AlgorithmRole.Encryption),
            Use(AlgorithmCatalog.Aes(128), AlgorithmRole.Encryption)));

        Assert.Equal(["QDAY2001/a/Encryption", "QDAY2002/a/Encryption"], findings.Select(f => f.Id));
    }

    [Fact]
    public void The_same_algorithm_listed_twice_still_gets_distinct_ids()
    {
        var rsa = Use(AlgorithmCatalog.Rsa(2048), AlgorithmRole.PublicKey);

        var findings = new FindingEvaluator().Evaluate(Key(rsa, rsa, rsa));

        Assert.Equal(3, findings.Select(f => f.Id).Distinct(StringComparer.Ordinal).Count());
        Assert.Equal("QDAY2001/a/PublicKey/RSA-2048", findings[0].Id);
        Assert.Equal("QDAY2001/a/PublicKey/RSA-2048#2", findings[1].Id);
        Assert.Equal("QDAY2001/a/PublicKey/RSA-2048#3", findings[2].Id);
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Algorithms;
using QDay.Core.Model;
using QDay.Core.Scoring;

namespace QDay.Core.Tests;

/// <summary>The verdict of an asset: <see cref="CryptoAsset.Safety"/> and <see cref="CryptoAsset.IsQuantumSafe"/>.</summary>
public class CryptoAssetSafetyTests
{
    // From worst to best. The test does not take the order from the code under test.
    private static readonly QuantumSafety[] WorstToBest =
    [
        QuantumSafety.Vulnerable,
        QuantumSafety.Unknown,
        QuantumSafety.Weakened,
        QuantumSafety.Transitional,
        QuantumSafety.Safe,
    ];


    private static CryptoAlgorithm Named(string name)
    {
        Assert.True(AlgorithmCatalog.TryGetByName(name, out var algorithm), name);
        return algorithm;
    }

    private static CryptoAlgorithm Algorithm(QuantumSafety safety) => safety switch
    {
        QuantumSafety.Vulnerable => AlgorithmCatalog.Rsa(2048),
        QuantumSafety.Unknown => AlgorithmCatalog.FromPublicKeyOid("1.2.3.4.5"),
        QuantumSafety.Weakened => Named("AES-128"),
        QuantumSafety.Transitional => Named("X25519MLKEM768"),
        QuantumSafety.Safe => Named("ML-DSA-65"),

        // A value that is not a member of the enum cannot come from the catalog.
        _ => new CryptoAlgorithm("odd", AlgorithmFamily.Unknown, safety, "The test made this up.", null, null, null, null),
    };

    private static AlgorithmUse Use(QuantumSafety safety, AlgorithmRole role = AlgorithmRole.Unknown) =>
        new() { Algorithm = Algorithm(safety), Role = role };

    private static CryptoAsset Asset(params AlgorithmUse[] uses) => new()
    {
        Id = "asset-1",
        Kind = CryptoAssetKind.Key,
        Name = "my-key",
        Location = AssetLocation.Local("asset-1"),
        Algorithms = uses,
    };

    private static CryptoAsset AssetOf(params QuantumSafety[] safeties) => Asset([.. safeties.Select(safety => Use(safety))]);

    private static CryptoAsset Certificate(QuantumSafety key, QuantumSafety signature) => new()
    {
        Id = "cert-1",
        Kind = CryptoAssetKind.Certificate,
        Name = "web-cert",
        Location = AssetLocation.Local("cert-1"),
        Algorithms = [Use(key, AlgorithmRole.PublicKey), Use(signature, AlgorithmRole.Signature)],
        Certificate = new CertificateDetails
        {
            Subject = "CN=web-cert",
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

    // The worst of some safeties by the order of the specification: the one that comes first in WorstToBest.
    private static QuantumSafety Worst(params QuantumSafety[] safeties) =>
        WorstToBest[safeties.Min(safety => Array.IndexOf(WorstToBest, safety))];

    /// <summary>Every list of one to three safeties drawn from the given ones, in every order.</summary>
    private static List<QuantumSafety[]> Lists(params QuantumSafety[] from)
    {
        var lists = new List<QuantumSafety[]>();
        foreach (var a in from)
        {
            lists.Add([a]);
            foreach (var b in from)
            {
                lists.Add([a, b]);
                foreach (var c in from)
                {
                    lists.Add([a, b, c]);
                }
            }
        }

        return lists;
    }

    public static TheoryData<QuantumSafety, QuantumSafety> Pairs()
    {
        var data = new TheoryData<QuantumSafety, QuantumSafety>();
        foreach (var first in WorstToBest)
        {
            foreach (var second in WorstToBest)
            {
                data.Add(first, second);
            }
        }

        return data;
    }

    // Every pair is tried by the theory of the pairs. A third algorithm adds only where the worst one stands: first, in the middle or
    // last. Each class is the worst one in each position, and three different classes are tried in three orders.
    public static TheoryData<QuantumSafety, QuantumSafety, QuantumSafety> Triples()
    {
        var best = WorstToBest[^1];
        var data = new TheoryData<QuantumSafety, QuantumSafety, QuantumSafety>();
        foreach (var worst in WorstToBest)
        {
            data.Add(worst, best, best);
            if (worst != best)
            {
                data.Add(best, worst, best);
                data.Add(best, best, worst);
            }
        }

        data.Add(WorstToBest[0], WorstToBest[1], WorstToBest[2]);
        data.Add(WorstToBest[2], WorstToBest[1], WorstToBest[0]);
        data.Add(WorstToBest[1], WorstToBest[0], WorstToBest[2]);
        return data;
    }

    [Theory]
    [MemberData(nameof(Pairs))]
    public void The_verdict_of_two_algorithms_is_the_worse_one_in_either_order(QuantumSafety first, QuantumSafety second)
    {
        var asset = AssetOf(first, second);

        Assert.Equal(Worst(first, second), asset.Safety);
    }

    [Theory]
    [MemberData(nameof(Triples))]
    public void The_verdict_of_three_algorithms_is_the_worst_one_wherever_it_stands(QuantumSafety first, QuantumSafety second, QuantumSafety third)
    {
        var asset = AssetOf(first, second, third);

        Assert.Equal(Worst(first, second, third), asset.Safety);
    }

    [Theory]
    [InlineData(QuantumSafety.Vulnerable)]
    [InlineData(QuantumSafety.Unknown)]
    [InlineData(QuantumSafety.Weakened)]
    [InlineData(QuantumSafety.Transitional)]
    [InlineData(QuantumSafety.Safe)]
    public void The_verdict_of_one_algorithm_is_its_own_safety(QuantumSafety safety)
    {
        Assert.Equal(safety, AssetOf(safety).Safety);
    }

    [Fact]
    public void An_asset_without_algorithms_is_unknown_and_not_safe()
    {
        var asset = Asset();

        Assert.Equal(QuantumSafety.Unknown, asset.Safety);
        Assert.False(asset.IsQuantumSafe);
    }

    // Values on both sides of the enum and directly next to it: a check by bounds instead of by membership would let one of them through as safe.
    [Theory]
    [InlineData(-1)]
    [InlineData(5)]
    [InlineData(99)]
    [InlineData(int.MinValue)]
    [InlineData(int.MaxValue)]
    public void A_safety_that_is_not_a_member_of_the_enum_counts_as_unknown(int value)
    {
        var notAMember = (QuantumSafety)value;
        Assert.False(Enum.IsDefined(notAMember));

        Assert.Equal(QuantumSafety.Unknown, AssetOf(notAMember).Safety);
        Assert.Equal(QuantumSafety.Unknown, AssetOf(notAMember, QuantumSafety.Safe).Safety);
        Assert.Equal(QuantumSafety.Unknown, AssetOf(QuantumSafety.Safe, notAMember).Safety);
        Assert.False(AssetOf(notAMember).IsQuantumSafe);
        Assert.False(AssetOf(QuantumSafety.Safe, notAMember).IsQuantumSafe);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(5)]
    [InlineData(99)]
    [InlineData(int.MinValue)]
    [InlineData(int.MaxValue)]
    public void A_safety_that_is_not_a_member_of_the_enum_ranks_as_unknown_against_the_others(int value)
    {
        var notAMember = (QuantumSafety)value;

        // Worse than Weakened and Transitional, like Unknown; and Vulnerable still wins.
        Assert.Equal(QuantumSafety.Unknown, AssetOf(notAMember, QuantumSafety.Weakened).Safety);
        Assert.Equal(QuantumSafety.Unknown, AssetOf(QuantumSafety.Transitional, notAMember).Safety);
        Assert.Equal(QuantumSafety.Vulnerable, AssetOf(notAMember, QuantumSafety.Vulnerable).Safety);
        Assert.Equal(QuantumSafety.Vulnerable, AssetOf(QuantumSafety.Vulnerable, notAMember, QuantumSafety.Safe).Safety);
    }

    [Theory]
    [InlineData(QuantumSafety.Vulnerable, false)]
    [InlineData(QuantumSafety.Unknown, false)]
    [InlineData(QuantumSafety.Weakened, false)]
    [InlineData(QuantumSafety.Transitional, false)]
    [InlineData(QuantumSafety.Safe, true)]
    public void Only_a_safe_verdict_is_quantum_safe(QuantumSafety safety, bool expected)
    {
        var asset = AssetOf(safety);

        Assert.Equal(safety, asset.Safety);
        Assert.Equal(expected, asset.IsQuantumSafe);
    }

    [Fact]
    public void A_hybrid_next_to_a_safe_algorithm_is_transitional_so_that_a_caller_can_accept_it_on_purpose()
    {
        var asset = AssetOf(QuantumSafety.Safe, QuantumSafety.Transitional);

        Assert.False(asset.IsQuantumSafe);
        Assert.True(asset.Safety is QuantumSafety.Safe or QuantumSafety.Transitional);
    }

    [Theory]
    [InlineData(AlgorithmRole.Unknown)]
    [InlineData(AlgorithmRole.PublicKey)]
    [InlineData(AlgorithmRole.Signature)]
    [InlineData(AlgorithmRole.KeyExchange)]
    [InlineData(AlgorithmRole.Encryption)]
    [InlineData(AlgorithmRole.KeyWrap)]
    [InlineData(AlgorithmRole.Integrity)]
    public void The_role_of_an_algorithm_plays_no_part(AlgorithmRole role)
    {
        // The vulnerable algorithm has the role under test, the safe one has another. The verdict does not depend on which is which.
        var other = role == AlgorithmRole.Integrity ? AlgorithmRole.PublicKey : AlgorithmRole.Integrity;

        var vulnerableInRole = Asset(Use(QuantumSafety.Safe, other), Use(QuantumSafety.Vulnerable, role));
        var vulnerableElsewhere = Asset(Use(QuantumSafety.Vulnerable, other), Use(QuantumSafety.Safe, role));

        Assert.Equal(QuantumSafety.Vulnerable, vulnerableInRole.Safety);
        Assert.Equal(QuantumSafety.Vulnerable, vulnerableElsewhere.Safety);
    }

    [Fact]
    public void An_asset_that_is_not_a_certificate_has_no_finding_exactly_when_it_is_quantum_safe()
    {
        var evaluator = new FindingEvaluator();
        var lists = Lists(WorstToBest);
        Assert.Equal(155, lists.Count);

        foreach (var safeties in lists)
        {
            var asset = AssetOf(safeties);
            var findings = evaluator.Evaluate(asset);

            Assert.True(findings.Count == 0 == asset.IsQuantumSafe, $"[{string.Join(", ", safeties)}]: {findings.Count} finding(s), verdict {asset.Safety}.");
        }
    }

    [Fact]
    public void A_certificate_has_no_finding_exactly_when_it_is_quantum_safe()
    {
        var evaluator = new FindingEvaluator();
        QuantumSafety[] drawn = [QuantumSafety.Vulnerable, QuantumSafety.Unknown, QuantumSafety.Transitional, QuantumSafety.Safe];

        var combinations = 0;
        foreach (var key in drawn)
        {
            foreach (var signature in drawn)
            {
                var asset = Certificate(key, signature);
                var findings = evaluator.Evaluate(asset);
                combinations++;

                Assert.True(findings.Count == 0 == asset.IsQuantumSafe, $"key {key}, signature {signature}: {findings.Count} finding(s), verdict {asset.Safety}.");
            }
        }

        Assert.Equal(16, combinations);
    }

    [Fact]
    public void The_algorithm_tables_cannot_classify_the_key_or_the_signature_of_a_certificate_as_weakened_or_hybrid()
    {
        // The evaluator gives a certificate a finding only for a Vulnerable, Unknown or Transitional key or signature. Weakened is left out.
        // That is harmless as long as the OID tables never produce Weakened for a certificate: only the AES and 3DES families are Weakened,
        // and no OID of the public-key or signature tables belongs to them.
        var keys = AlgorithmTables.PublicKeys.Keys.Select(oid => AlgorithmCatalog.FromPublicKeyOid(oid));
        var signatures = AlgorithmTables.Signatures.Keys.Select(oid => AlgorithmCatalog.FromSignatureOid(oid));
        var all = keys.Concat(signatures).ToList();

        Assert.True(all.Count > 40);
        Assert.DoesNotContain(all, algorithm => algorithm.Safety == QuantumSafety.Weakened);
        Assert.DoesNotContain(all, algorithm => algorithm.Safety == QuantumSafety.Transitional);
        Assert.Contains(all, algorithm => algorithm.Safety == QuantumSafety.Safe);
        Assert.Contains(all, algorithm => algorithm.Safety == QuantumSafety.Vulnerable);
    }

    [Fact]
    public void A_certificate_with_a_weakened_algorithm_has_no_finding_but_is_not_quantum_safe()
    {
        // Pins what the code does today. The evaluator looks for a Vulnerable, Unknown or Transitional key or signature in a certificate and, when it finds
        // none, returns nothing: a Weakened one is not looked at. The verdict does look at it. The two differ only for an asset that no OID table can
        // produce (see the test above), so this asset is built by hand. The verdict is the safe side: it never calls such a certificate safe.
        var asset = Certificate(QuantumSafety.Weakened, QuantumSafety.Safe);

        Assert.Empty(new FindingEvaluator().Evaluate(asset));
        Assert.Equal(QuantumSafety.Weakened, asset.Safety);
        Assert.False(asset.IsQuantumSafe);
    }

    [Fact]
    public void Two_equal_assets_stay_equal()
    {
        var uses = new[] { Use(QuantumSafety.Safe, AlgorithmRole.PublicKey), Use(QuantumSafety.Vulnerable, AlgorithmRole.Signature) };
        var first = Asset(uses);
        var second = Asset(uses);

        Assert.Equal(first, second);
        Assert.True(first == second);
        Assert.Equal(first.GetHashCode(), second.GetHashCode());
        Assert.Equal(first.Safety, second.Safety);
    }

    [Fact]
    public void With_keeps_working_and_the_verdict_follows_the_algorithms_of_the_copy()
    {
        var asset = AssetOf(QuantumSafety.Vulnerable);

        var renamed = asset with { Name = "other" };
        var safe = asset with { Algorithms = [Use(QuantumSafety.Safe)] };

        Assert.Equal("other", renamed.Name);
        Assert.Equal(QuantumSafety.Vulnerable, renamed.Safety);
        Assert.Equal("my-key", asset.Name);
        Assert.Equal(asset with { }, asset);
        Assert.Equal(QuantumSafety.Safe, safe.Safety);
        Assert.True(safe.IsQuantumSafe);
        Assert.Equal(QuantumSafety.Vulnerable, asset.Safety);
    }

    [Fact]
    public void The_printed_form_of_an_asset_names_the_verdict()
    {
        var text = AssetOf(QuantumSafety.Vulnerable).ToString();

        Assert.Contains("Safety = Vulnerable", text, StringComparison.Ordinal);
        Assert.Contains("IsQuantumSafe = False", text, StringComparison.Ordinal);
    }
}

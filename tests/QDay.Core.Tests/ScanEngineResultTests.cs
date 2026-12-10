// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Algorithms;
using QDay.Core.Certificates;
using QDay.Core.Model;
using QDay.Core.Scanning;
using QDay.Core.Scoring;

namespace QDay.Core.Tests;

[Collection(ScanEngineSerial.Name)]
public class ScanEngineResultTests
{
    [Fact]
    public async Task Duplicate_asset_ids_are_reported_once_and_the_first_pair_in_order_wins()
    {
        var zetaDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var alpha = Fakes.Provider("alpha", async (c, token) =>
        {
            // Finish after zeta, so that arrival order is the opposite of the documented order.
            await zetaDone.Task.WaitAsync(token).ConfigureAwait(false);
            await Fakes.Examine(c, Fakes.Asset("dup", name: "from alpha")).ConfigureAwait(false);
        });
        var zeta = Fakes.Provider("zeta", async (c, _) =>
        {
            await Fakes.Examine(c, Fakes.Asset("dup", name: "from zeta")).ConfigureAwait(false);
            zetaDone.SetResult();
        });

        var result = await new ScanEngine([zeta, alpha], new ScanEngineOptions { MaxConcurrentScopes = 2 })
            .RunAsync(cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal("from alpha", Assert.Single(result.Assets).Name);
        Assert.Single(result.Findings);
        Assert.Equal(2, result.Scopes.Count);
        Assert.All(result.Scopes, o => Assert.Equal(1, o.AssetsFound));
    }

    private static ScanEngine UnsortedEngine()
    {
        FakeAnalyzer Make(string id, params string[] assetIds) =>
            Fakes.Analyzer(id, "vault", (c, _) =>
            {
                c.ResourceExamined();
                foreach (var assetId in assetIds)
                {
                    c.Report(Fakes.Asset(assetId));
                }

                c.Report(Fakes.Skipped(c.Scope.ProviderName, "res-" + assetIds[0], SkipReason.Throttled));
                c.Report(Fakes.Skipped(c.Scope.ProviderName, "res-" + assetIds[0], SkipReason.Forbidden));
                return Task.CompletedTask;
            });

        FakeProvider Make2(string name, string firstScope, string secondScope, string kind, string[] analyzerIds) =>
            new(
                name,
                [Make(analyzerIds[0], "z-" + name, "m-" + name), Make(analyzerIds[1], "a-" + name)],
                (context, ct) =>
                {
                    context.Report(new UnresolvedTarget { ProviderName = name, Kind = "t2", Id = "b", Reason = SkipReason.NotFound });
                    context.Report(new UnresolvedTarget { ProviderName = name, Kind = "t1", Id = "z", Reason = SkipReason.NotFound });
                    context.Report(new UnresolvedTarget { ProviderName = name, Kind = "t1", Id = "a", Reason = SkipReason.NotFound });
                    return FakeProvider.ToAsync(
                        [Fakes.Scope(name, kind, secondScope), Fakes.Scope(name, "vault", firstScope), Fakes.Scope(name, kind, firstScope)],
                        ct);
                });

        return new ScanEngine(
            [
                Make2("b", "s2", "s1", "vault", ["an-2", "an-1"]),
                Make2("a", "s2", "s1", "vault", ["an-2", "an-1"]),
            ],
            new ScanEngineOptions { MaxConcurrentScopes = 3, TimeProvider = new FixedTimeProvider(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero)) });
    }

    [Fact]
    public async Task Every_list_in_the_result_is_sorted()
    {
        var result = await UnsortedEngine().RunAsync(cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(["a-a", "a-b", "m-a", "m-b", "z-a", "z-b"], result.Assets.Select(a => a.Id));
        Assert.Equal(result.Assets.Select(a => a.Id), result.Findings.Select(f => f.AssetId));
        Assert.Equal(
            result.Scopes.OrderBy(o => o.Scope.ProviderName, StringComparer.Ordinal).ThenBy(o => o.Scope.Kind, StringComparer.Ordinal).ThenBy(o => o.Scope.Id, StringComparer.Ordinal).ThenBy(o => o.AnalyzerId, StringComparer.Ordinal),
            result.Scopes);
        Assert.Equal("a", result.Scopes[0].Scope.ProviderName);
        Assert.Equal("an-1", result.Scopes[0].AnalyzerId);
        Assert.Equal(12, result.Scopes.Count);
        Assert.Equal(
            result.Skipped.OrderBy(s => s.ProviderName, StringComparer.Ordinal).ThenBy(s => s.ResourceId, StringComparer.Ordinal).ThenBy(s => s.Reason),
            result.Skipped);
        Assert.Equal(
            ["a/t1/a", "a/t1/z", "a/t2/b", "b/t1/a", "b/t1/z", "b/t2/b"],
            result.UnresolvedTargets.Select(u => $"{u.ProviderName}/{u.Kind}/{u.Id}"));
    }

    [Fact]
    public async Task Findings_are_ordered_by_score_then_rule_then_asset()
    {
        static CryptoAsset With(string id, AlgorithmRole role, CryptoAlgorithm algorithm) =>
            Fakes.Asset(id, new AlgorithmUse { Algorithm = algorithm, Role = role });
        var rsa = AlgorithmCatalog.Rsa(2048);
        var aes128 = AlgorithmCatalog.Aes(128);
        var provider = Fakes.Provider("p", (c, _) => Fakes.Examine(
            c,
            With("weak", AlgorithmRole.Encryption, aes128),          // QDAY2002, 10 + 30
            With("b-key", AlgorithmRole.PublicKey, rsa),             // QDAY2001, 40 + 10
            With("a-key", AlgorithmRole.PublicKey, rsa),             // QDAY2001, 40 + 10
            With("exchange", AlgorithmRole.KeyExchange, rsa)));      // QDAY2001, 40 + 30

        var result = await Fakes.Run(provider);

        Assert.Equal(
            ["exchange", "a-key", "b-key", "weak"],
            result.Findings.Select(f => f.AssetId));
        Assert.Equal([70, 50, 50, 40], result.Findings.Select(f => f.Score));
    }

    [Fact]
    public async Task Two_runs_over_the_same_fakes_give_equal_results()
    {
        var engine = UnsortedEngine();

        var first = await engine.RunAsync(cancellationToken: TestContext.Current.CancellationToken);
        var second = await engine.RunAsync(cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(first.Status, second.Status);
        Assert.Equal(first.StartedAt, second.StartedAt);
        Assert.Equal(first.CompletedAt, second.CompletedAt);
        Assert.Equal(first.Weights, second.Weights);
        Assert.Equal(first.Assets.Select(a => a.Id), second.Assets.Select(a => a.Id));
        Assert.Equal(first.Skipped, second.Skipped);
        Assert.Equal(first.Scopes, second.Scopes);
        Assert.Equal(first.UnresolvedTargets, second.UnresolvedTargets);
        Assert.Equal(Describe(first.Findings), Describe(second.Findings));
    }

    private static string[] Describe(IReadOnlyList<Finding> findings) =>
        [.. findings.Select(f => $"{f.Id}|{f.Score}|{f.Priority}|{string.Join(',', f.Factors.Select(x => x.Name + "=" + x.Points))}")];

    [Fact]
    public async Task Findings_are_produced_with_the_configured_weights()
    {
        var weights = ScoringWeights.Default with { VulnerableAlgorithm = 55, AuthenticationExposure = 5, MediumThreshold = 60, HighThreshold = 70 };
        var provider = Fakes.Provider("p", (c, _) => Fakes.Examine(c, Fakes.Asset("a")));

        var result = await new ScanEngine([provider], new ScanEngineOptions { Weights = weights })
            .RunAsync(cancellationToken: TestContext.Current.CancellationToken);

        var finding = Assert.Single(result.Findings);
        Assert.Equal(60, finding.Score);
        Assert.Equal(FindingPriority.Medium, finding.Priority);
        Assert.Same(weights, result.Weights);
        Assert.True(result.HasFindingsAtOrAbove(FindingPriority.Medium));
    }

    [Fact]
    public async Task Findings_use_the_engine_clock_for_expiry()
    {
        using var certificate = TestCertificate.Rsa(
            2048,
            new CertificateOptions
            {
                NotBefore = new DateTimeOffset(2020, 1, 1, 0, 0, 0, TimeSpan.Zero),
                NotAfter = new DateTimeOffset(2021, 1, 1, 0, 0, 0, TimeSpan.Zero),
            });
        var expired = CertificateInspector.Inspect(certificate.Certificate, new AssetLocation { ProviderId = "p", ResourceId = "cert-1", ResourceType = "fake/cert" });
        var provider = Fakes.Provider("p", (c, _) => Fakes.Examine(c, expired));

        var past = await new ScanEngine([provider], new ScanEngineOptions { TimeProvider = new FixedTimeProvider(new DateTimeOffset(2020, 6, 1, 0, 0, 0, TimeSpan.Zero)) })
            .RunAsync(cancellationToken: TestContext.Current.CancellationToken);
        var future = await new ScanEngine([provider], new ScanEngineOptions { TimeProvider = new FixedTimeProvider(new DateTimeOffset(2025, 6, 1, 0, 0, 0, TimeSpan.Zero)) })
            .RunAsync(cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(Assert.Single(past.Findings).Score - 30, Assert.Single(future.Findings).Score);
    }

    [Fact]
    public async Task Progress_is_reported_once_per_pair_with_correct_totals()
    {
        var provider = new FakeProvider(
            "p",
            [
                Fakes.Analyzer("a", "vault", (c, _) => Fakes.Examine(c, Fakes.Asset("a-" + c.Scope.Id))),
                Fakes.Analyzer("b", "vault", (c, _) =>
                {
                    c.Report(Fakes.Skipped("p", "s-" + c.Scope.Id));
                    return Task.CompletedTask;
                }),
            ],
            [Fakes.Scope("p", "vault", "v1"), Fakes.Scope("p", "vault", "v2")]);
        var progress = new ListProgress();

        await new ScanEngine([provider], new ScanEngineOptions { MaxConcurrentScopes = 3 })
            .RunAsync(progress, TestContext.Current.CancellationToken);

        Assert.Equal(4, progress.Reports.Count);
        Assert.All(progress.Reports, r => Assert.Equal(4, r.PairsTotal));
        Assert.Equal([1, 2, 3, 4], progress.Reports.Select(r => r.PairsCompleted));
        Assert.Equal(2, progress.Reports[^1].AssetsFound);
        Assert.Equal(2, progress.Reports[^1].ResourcesSkipped);
        Assert.Equal(
            ["a/v1", "a/v2", "b/v1", "b/v2"],
            progress.Reports.Select(r => r.AnalyzerId + "/" + r.Scope!.Id).Order(StringComparer.Ordinal));
        Assert.All(progress.Reports, r => Assert.True(r.AssetsFound >= 0 && r.AssetsFound <= 2));
    }
}

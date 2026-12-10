// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Scanning;
using QDay.Core.Scoring;

namespace QDay.Core.Tests;

[Collection(ScanEngineSerial.Name)]
public class ScanEngineConstructionTests
{
    [Fact]
    public void Constructor_rejects_no_providers()
    {
        Assert.Throws<ArgumentException>(() => new ScanEngine([]));
    }

    [Fact]
    public void Constructor_rejects_duplicate_provider_names()
    {
        var ex = Assert.Throws<ArgumentException>(() => new ScanEngine([Fakes.Provider("same"), Fakes.Provider("same")]));
        Assert.Contains("same", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void Constructor_rejects_max_concurrent_scopes_below_one(int value)
    {
        var options = new ScanEngineOptions { MaxConcurrentScopes = value };

        Assert.Throws<ArgumentException>(() => new ScanEngine([Fakes.Provider("p")], options));
    }

    [Fact]
    public async Task Options_are_copied_so_later_changes_have_no_effect()
    {
        var weights = ScoringWeights.Default with { VulnerableAlgorithm = 41 };
        var start = new DateTimeOffset(2030, 1, 2, 3, 4, 5, TimeSpan.Zero);
        var options = new ScanEngineOptions
        {
            Weights = weights,
            MaxConcurrentScopes = 1,
            TimeProvider = new FixedTimeProvider(start),
        };
        var engine = new ScanEngine([Fakes.Provider("p", (c, _) => Fakes.Examine(c, Fakes.Asset("a")))], options);

        options.Weights = ScoringWeights.Default with { VulnerableAlgorithm = 1 };
        options.MaxConcurrentScopes = 0;
        options.TimeProvider = new FixedTimeProvider(start.AddYears(1));
        var result = await engine.RunAsync(cancellationToken: TestContext.Current.CancellationToken);

        Assert.Same(weights, result.Weights);
        Assert.Equal(start, result.StartedAt);
        Assert.Equal(start, result.CompletedAt);
        Assert.Equal(51, Assert.Single(result.Findings).Score);
    }

    [Fact]
    public async Task Analyzer_runs_only_for_scopes_whose_kind_it_lists()
    {
        var seen = new List<string>();
        Task Record(string analyzer, AnalyzerContext context)
        {
            lock (seen)
            {
                seen.Add(analyzer + ":" + context.Scope.Id);
            }

            return Task.CompletedTask;
        }

        var provider = new FakeProvider(
            "p",
            [
                new FakeAnalyzer("vaults", ["vault"], (c, _) => Record("vaults", c)),
                new FakeAnalyzer("subs", ["subscription"], (c, _) => Record("subs", c)),
                new FakeAnalyzer("both", ["vault", "subscription"], (c, _) => Record("both", c)),
            ],
            [
                Fakes.Scope("p", "vault", "v1"),
                Fakes.Scope("p", "subscription", "s1"),
                Fakes.Scope("p", "other", "o1"),
            ]);
        var progress = new ListProgress();

        var result = await new ScanEngine([provider]).RunAsync(progress, TestContext.Current.CancellationToken);

        Assert.Equal(["both:s1", "both:v1", "subs:s1", "vaults:v1"], seen.Order(StringComparer.Ordinal));
        Assert.Equal(4, result.Scopes.Count);
        Assert.DoesNotContain(result.Scopes, o => o.Scope.Id == "o1");
        Assert.All(progress.Reports, r => Assert.Equal(4, r.PairsTotal));
    }

    [Fact]
    public async Task Concurrency_never_exceeds_max_concurrent_scopes()
    {
        var running = 0;
        var peak = 0;
        var entered = new SemaphoreSlim(0);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        async Task Body(AnalyzerContext context, CancellationToken token)
        {
            var now = Interlocked.Increment(ref running);
            int seen;
            do
            {
                seen = Volatile.Read(ref peak);
            }
            while (now > seen && Interlocked.CompareExchange(ref peak, now, seen) != seen);

            entered.Release();
            await release.Task.WaitAsync(token).ConfigureAwait(false);
            Interlocked.Decrement(ref running);
            context.ResourceExamined();
        }

        var scopes = Enumerable.Range(0, 6).Select(i => Fakes.Scope("p", "vault", "v" + i)).ToArray();
        var provider = new FakeProvider("p", [Fakes.Analyzer("a", "vault", Body)], scopes);
        var engine = new ScanEngine([provider], new ScanEngineOptions { MaxConcurrentScopes = 2 });

        var run = engine.RunAsync(cancellationToken: TestContext.Current.CancellationToken);
        await entered.WaitAsync(TestContext.Current.CancellationToken);
        await entered.WaitAsync(TestContext.Current.CancellationToken);
        await Task.Delay(100, TestContext.Current.CancellationToken);

        Assert.Equal(2, Volatile.Read(ref running));
        release.SetResult();
        var result = await run;

        Assert.Equal(2, Volatile.Read(ref peak));
        Assert.Equal(6, result.Scopes.Count);
    }

    [Fact]
    public void DescribePermissions_lists_providers_in_the_order_given()
    {
        var first = new FakeProvider("first", [], [], [Fakes.Permission("first")]);
        var second = new FakeProvider("second", [], [], [Fakes.Permission("second")]);

        var actions = new ScanEngine([second, first]).DescribePermissions().Select(p => p.Action);

        Assert.Equal(["second", "first"], actions);
    }

    [Fact]
    public void DescribePermissions_defaults_to_the_analyzer_permissions_in_analyzer_order()
    {
        var provider = new FakeProvider(
            "p",
            [
                new FakeAnalyzer("a", ["vault"], permissions: [Fakes.Permission("a1"), Fakes.Permission("a2")]),
                new FakeAnalyzer("b", ["vault"], permissions: [Fakes.Permission("b1")]),
            ],
            []);

        var actions = new ScanEngine([provider]).DescribePermissions().Select(p => p.Action);

        Assert.Equal(["a1", "a2", "b1"], actions);
    }

    [Fact]
    public void DescribePermissions_uses_a_provider_override_instead_of_the_analyzers()
    {
        var provider = new FakeProvider(
            "p",
            [new FakeAnalyzer("a", ["vault"], permissions: [Fakes.Permission("from-analyzer")])],
            [],
            [Fakes.Permission("from-provider")]);

        var actions = new ScanEngine([provider]).DescribePermissions().Select(p => p.Action);

        Assert.Equal(["from-provider"], actions);
    }
}

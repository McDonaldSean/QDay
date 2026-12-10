// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.Metrics;

using QDay.Core.Diagnostics;
using QDay.Core.Model;
using QDay.Core.Scanning;

namespace QDay.Core.Tests;

[Collection(ScanEngineSerial.Name)]
public class ScanEngineRobustnessTests
{
    private sealed class ThrowingAnalyzersProvider : ScanProvider
    {
        public override string Id => "fake";

        public override string Name => "throwing-analyzers";

        public override IReadOnlyList<CryptoAnalyzer> Analyzers => throw new InvalidOperationException("Analyzers failed");

        public override IAsyncEnumerable<ScanScope> ResolveScopesAsync(ScopeResolutionContext context, CancellationToken cancellationToken) =>
            FakeProvider.ToAsync([Fakes.Scope(Name, "vault", "v1")], cancellationToken);
    }

    private sealed class ThrowingDescriptorAnalyzer : CryptoAnalyzer
    {
        public override AnalyzerDescriptor Descriptor => throw new NotSupportedException("Descriptor failed");

        public override Task AnalyzeAsync(AnalyzerContext context, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    [Fact]
    public async Task A_provider_whose_analyzers_throw_is_reported_as_unresolved_and_the_scan_goes_on()
    {
        var good = Fakes.Provider("good", (c, _) => Fakes.Examine(c, Fakes.Asset("a")));

        var result = await Fakes.Run(new ThrowingAnalyzersProvider(), good);

        var target = Assert.Single(result.UnresolvedTargets);
        Assert.Equal("throwing-analyzers", target.ProviderName);
        Assert.Equal("provider", target.Kind);
        Assert.Equal("throwing-analyzers", target.Id);
        Assert.Equal(SkipReason.Error, target.Reason);
        Assert.Equal(nameof(InvalidOperationException), target.ErrorCode);
        Assert.Equal("a", Assert.Single(result.Assets).Id);
        Assert.Equal(ScanStatus.Partial, result.Status);
    }

    [Fact]
    public async Task An_analyzer_whose_descriptor_throws_is_reported_once_per_provider()
    {
        var provider = new FakeProvider(
            "p",
            [new ThrowingDescriptorAnalyzer()],
            [Fakes.Scope("p", "vault", "v1"), Fakes.Scope("p", "vault", "v2")]);

        var result = await Fakes.Run(provider);

        var target = Assert.Single(result.UnresolvedTargets);
        Assert.Equal("p", target.ProviderName);
        Assert.Equal(nameof(NotSupportedException), target.ErrorCode);
        Assert.Empty(result.Scopes);
        Assert.Equal(ScanStatus.NothingScanned, result.Status);
    }

    [Fact]
    public async Task A_scan_integrity_exception_inside_an_aggregate_exception_still_stops_the_scan()
    {
        var provider = Fakes.Provider("p", (_, _) => throw new AggregateException(new ScanIntegrityException("guard")));

        var ex = await Assert.ThrowsAsync<ScanIntegrityException>(() => Fakes.Run(provider));

        Assert.Equal("guard", ex.Message);
    }

    [Fact]
    public async Task A_scan_integrity_exception_inside_a_target_invocation_exception_still_stops_the_scan()
    {
        var provider = Fakes.Provider("p", (_, _) => throw new System.Reflection.TargetInvocationException(new ScanIntegrityException("guard")));

        await Assert.ThrowsAsync<ScanIntegrityException>(() => Fakes.Run(provider));
    }

    [Fact]
    public async Task A_scan_integrity_exception_that_is_the_inner_exception_of_a_wrapper_still_stops_the_scan()
    {
        var guard = new ScanIntegrityException("guard");
        var provider = Fakes.Provider("p", (_, _) => throw new InvalidOperationException("wrapper", guard));

        var ex = await Assert.ThrowsAsync<ScanIntegrityException>(() => Fakes.Run(provider));

        Assert.Same(guard, ex);
    }

    [Fact]
    public async Task A_scan_integrity_exception_two_wrappers_down_still_stops_the_scan()
    {
        var guard = new ScanIntegrityException("guard");
        var provider = Fakes.Provider("p", (_, _) => throw new InvalidOperationException("outer", new IOException("inner", guard)));

        var ex = await Assert.ThrowsAsync<ScanIntegrityException>(() => Fakes.Run(provider));

        Assert.Same(guard, ex);
    }

    [Fact]
    public async Task A_scan_integrity_exception_in_a_later_entry_of_an_aggregate_inside_a_wrapper_still_stops_the_scan()
    {
        var guard = new ScanIntegrityException("guard");
        var provider = Fakes.Provider("p", (_, _) => throw new InvalidOperationException(
            "outer",
            new AggregateException(new IOException("first"), new TimeoutException("second", guard))));

        var ex = await Assert.ThrowsAsync<ScanIntegrityException>(() => Fakes.Run(provider));

        Assert.Same(guard, ex);
    }

    [Fact]
    public async Task A_wrapped_scan_integrity_exception_from_scope_resolution_propagates()
    {
        var guard = new ScanIntegrityException("guard");
        var provider = new FakeProvider(
            "p",
            [Fakes.Analyzer("a", "vault")],
            (_, ct) => FakeProvider.ThenThrow([], new InvalidOperationException("wrapper", guard), ct));

        var ex = await Assert.ThrowsAsync<ScanIntegrityException>(() => Fakes.Run(provider));

        Assert.Same(guard, ex);
    }

    [Fact]
    public async Task A_wrapper_around_an_ordinary_exception_is_still_an_ordinary_failure()
    {
        var failing = Fakes.Analyzer("failing", "vault", (_, _) => throw new InvalidOperationException("outer", new IOException("inner")));
        var fine = Fakes.Analyzer("fine", "vault", (c, _) => Fakes.Examine(c, Fakes.Asset("a")));
        var provider = new FakeProvider("p", [failing, fine], [Fakes.Scope("p", "vault", "v1")]);

        var result = await Fakes.Run(provider);

        var failed = Assert.Single(result.Scopes, scope => scope.Status == ScopeStatus.Failed);
        Assert.Equal("failing", failed.AnalyzerId);
        Assert.Equal(nameof(InvalidOperationException), failed.ErrorCode);
        Assert.Equal("a", Assert.Single(result.Assets).Id);
    }

    [Fact]
    public async Task A_scan_integrity_exception_inside_an_aggregate_exception_from_scope_resolution_propagates()
    {
        var provider = new FakeProvider(
            "p",
            [Fakes.Analyzer("a", "vault")],
            (_, ct) => FakeProvider.ThenThrow([], new AggregateException(new ScanIntegrityException("guard")), ct));

        await Assert.ThrowsAsync<ScanIntegrityException>(() => Fakes.Run(provider));
    }

    [Fact]
    public async Task A_scan_integrity_exception_wins_while_other_pairs_are_still_running()
    {
        var running = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var waiting = Fakes.Analyzer("waiting", "vault", async (_, token) =>
        {
            running.SetResult();
            await Task.Delay(Timeout.Infinite, token).ConfigureAwait(false);
        });
        var aborting = Fakes.Analyzer("aborting", "vault", async (_, _) =>
        {
            await running.Task.ConfigureAwait(false);
            throw new ScanIntegrityException("guard");
        });
        var provider = new FakeProvider("p", [waiting, aborting], [Fakes.Scope("p", "vault", "v1")]);

        var ex = await Assert.ThrowsAsync<ScanIntegrityException>(() => Fakes.Run(provider));

        Assert.Equal("guard", ex.Message);
    }

    [Fact]
    public async Task An_operation_canceled_exception_that_is_not_the_callers_is_an_ordinary_failure()
    {
        using var other = new CancellationTokenSource();
        await other.CancelAsync();
        var failing = Fakes.Analyzer("timeout", "vault", (_, _) => throw new OperationCanceledException(other.Token));
        var fine = Fakes.Analyzer("fine", "vault", (c, _) => Fakes.Examine(c, Fakes.Asset("a")));
        var provider = new FakeProvider("p", [failing, fine], [Fakes.Scope("p", "vault", "v1")]);

        var result = await Fakes.Run(provider);

        var failed = result.Scopes.Single(o => o.AnalyzerId == "timeout");
        Assert.Equal(ScopeStatus.Failed, failed.Status);
        Assert.Equal(nameof(OperationCanceledException), failed.ErrorCode);
        Assert.Equal("a", Assert.Single(result.Assets).Id);
        Assert.Equal(ScanStatus.Partial, result.Status);
    }

    [Fact]
    public async Task A_task_canceled_exception_that_is_not_the_callers_is_an_ordinary_failure()
    {
        var provider = Fakes.Provider("p", (_, _) => throw new TaskCanceledException("HTTP timeout"));

        var result = await Fakes.Run(provider);

        Assert.Equal(nameof(TaskCanceledException), Assert.Single(result.Scopes).ErrorCode);
    }

    [Fact]
    public async Task An_operation_canceled_exception_from_scope_resolution_that_is_not_the_callers_is_unresolved()
    {
        var provider = new FakeProvider(
            "p",
            [Fakes.Analyzer("a", "vault")],
            (_, ct) => FakeProvider.ThenThrow([], new OperationCanceledException("resolution timed out"), ct));

        var result = await Fakes.Run(provider);

        var target = Assert.Single(result.UnresolvedTargets);
        Assert.Equal(nameof(OperationCanceledException), target.ErrorCode);
        Assert.Equal(SkipReason.Error, target.Reason);
    }

    [Fact]
    public async Task A_cancellation_after_the_last_pair_finished_returns_the_finished_result()
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        var provider = Fakes.Provider("p", async (c, _) =>
        {
            await Fakes.Examine(c, Fakes.Asset("a")).ConfigureAwait(false);
            await cts.CancelAsync().ConfigureAwait(false);
        });

        var result = await new ScanEngine([provider]).RunAsync(cancellationToken: cts.Token);

        Assert.Equal("a", Assert.Single(result.Assets).Id);
        Assert.Equal(ScanStatus.Complete, result.Status);
    }

    [Fact]
    public async Task A_progress_handler_that_throws_aborts_the_scan_with_its_exception()
    {
        var provider = Fakes.Provider("p", (c, _) => Fakes.Examine(c));
        var progress = new ThrowingProgress();

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => new ScanEngine([provider]).RunAsync(progress, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_slow_progress_handler_delays_the_scan_but_loses_no_report_and_keeps_the_order()
    {
        var scopes = Enumerable.Range(0, 6).Select(i => Fakes.Scope("p", "vault", "v" + i)).ToArray();
        var provider = new FakeProvider("p", [Fakes.Analyzer("a", "vault", (c, _) => Fakes.Examine(c))], scopes);
        var progress = new SlowProgress();

        await new ScanEngine([provider]).RunAsync(progress, TestContext.Current.CancellationToken);

        Assert.Equal([1, 2, 3, 4, 5, 6], progress.Completed);
    }

    [Fact]
    public async Task Assets_without_a_resource_examined_call_still_count_as_a_scan()
    {
        var provider = Fakes.Provider("p", (c, _) =>
        {
            c.Report(Fakes.Asset("a"));
            return Task.CompletedTask;
        });

        var result = await Fakes.Run(provider);

        Assert.Equal(ScanStatus.Complete, result.Status);
        Assert.Equal(0, Assert.Single(result.Scopes).ResourcesExamined);
        Assert.Equal(1, Assert.Single(result.Scopes).AssetsFound);
    }

    [Fact]
    public async Task Pairs_that_examine_nothing_and_report_nothing_are_complete_when_nothing_went_wrong()
    {
        var provider = Fakes.Provider("p");

        var result = await Fakes.Run(provider);

        Assert.Equal(ScanStatus.Complete, result.Status);
        Assert.Equal(ScopeStatus.Completed, Assert.Single(result.Scopes).Status);
        Assert.Empty(result.Skipped);
        Assert.Empty(result.UnresolvedTargets);
    }

    [Fact]
    public async Task Skipped_resources_that_differ_only_in_type_or_error_code_are_sorted_by_both()
    {
        var provider = Fakes.Provider("p", (c, _) =>
        {
            c.Report(Fakes.Skipped("p", "r", SkipReason.Forbidden) with { ResourceType = "b/type", ErrorCode = "Z" });
            c.Report(Fakes.Skipped("p", "r", SkipReason.Forbidden) with { ResourceType = "b/type", ErrorCode = "A" });
            c.Report(Fakes.Skipped("p", "r", SkipReason.Forbidden) with { ResourceType = "a/type", ErrorCode = "M" });
            c.Report(Fakes.Skipped("p", "r", SkipReason.Forbidden) with { ResourceType = "b/type", ErrorCode = null });
            return Task.CompletedTask;
        });

        var result = await Fakes.Run(provider);

        Assert.Equal(
            ["a/type|M", "b/type|", "b/type|A", "b/type|Z"],
            result.Skipped.Select(s => s.ResourceType + "|" + s.ErrorCode));
    }

    [Fact]
    public async Task Unresolved_targets_that_differ_only_in_reason_or_error_code_are_sorted_by_both()
    {
        var provider = new FakeProvider(
            "p",
            [Fakes.Analyzer("a", "vault")],
            (context, ct) =>
            {
                context.Report(Unresolved(SkipReason.NotFound, "B"));
                context.Report(Unresolved(SkipReason.Forbidden, "Z"));
                context.Report(Unresolved(SkipReason.Forbidden, "A"));
                context.Report(Unresolved(SkipReason.Forbidden, null));
                return FakeProvider.ToAsync([], ct);
            });

        var result = await Fakes.Run(provider);

        Assert.Equal(
            ["Forbidden|", "Forbidden|A", "Forbidden|Z", "NotFound|B"],
            result.UnresolvedTargets.Select(u => u.Reason + "|" + u.ErrorCode));

        static UnresolvedTarget Unresolved(SkipReason reason, string? code) =>
            new() { ProviderName = "p", Kind = "subscription", Id = "s", Reason = reason, ErrorCode = code };
    }

    [Fact]
    public async Task The_asset_counter_carries_the_provider_that_won_the_duplicate()
    {
        var measurements = new List<(string Provider, long Value)>();
        using var listener = new MeterListener
        {
            InstrumentPublished = (instrument, l) =>
            {
                if (instrument.Meter.Name == QDayDiagnostics.MeterName && instrument.Name == "qday.assets")
                {
                    l.EnableMeasurementEvents(instrument);
                }
            },
        };
        listener.SetMeasurementEventCallback<long>((_, value, tags, _) =>
        {
            foreach (var tag in tags)
            {
                if (tag.Key == "qday.provider")
                {
                    lock (measurements)
                    {
                        measurements.Add(((string)tag.Value!, value));
                    }
                }
            }
        });
        listener.Start();
        var zulu = Fakes.Provider("zulu-dup", (c, _) => Fakes.Examine(c, Fakes.Asset("same")));
        var alpha = Fakes.Provider("alpha-dup", (c, _) => Fakes.Examine(c, Fakes.Asset("same")));

        var result = await Fakes.Run(zulu, alpha);

        Assert.Single(result.Assets);
        var counted = Assert.Single(measurements);
        Assert.Equal("alpha-dup", counted.Provider);
        Assert.Equal(1, counted.Value);
    }

    [Fact]
    public async Task Scopes_are_ordered_by_the_provider_that_ran_them()
    {
        var zulu = new FakeProvider("zulu", [Fakes.Analyzer("z", "vault")], [Fakes.Scope("alpha", "vault", "1")]);
        var alpha = new FakeProvider("alpha", [Fakes.Analyzer("a", "vault")], [Fakes.Scope("zulu", "vault", "1")]);

        var result = await Fakes.Run(zulu, alpha);

        Assert.Equal(["a", "z"], result.Scopes.Select(o => o.AnalyzerId));
    }

    private sealed class ThrowingProgress : IProgress<ScanProgress>
    {
        public void Report(ScanProgress value) => throw new InvalidOperationException("handler failed");
    }

    private sealed class SlowProgress : IProgress<ScanProgress>
    {
        public List<int> Completed { get; } = [];

        public void Report(ScanProgress value)
        {
            Thread.Sleep(10);
            Completed.Add(value.PairsCompleted);
        }
    }
}

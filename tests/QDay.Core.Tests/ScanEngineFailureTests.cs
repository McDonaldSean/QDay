// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Model;
using QDay.Core.Scanning;

namespace QDay.Core.Tests;

[Collection(ScanEngineSerial.Name)]
public class ScanEngineFailureTests
{
    [Fact]
    public async Task Resolve_failure_becomes_an_unresolved_target_and_other_providers_continue()
    {
        var broken = new FakeProvider(
            "broken",
            [Fakes.Analyzer("x", "vault")],
            (_, ct) => FakeProvider.ThenThrow([], new InvalidOperationException("secret detail from the service"), ct));
        var good = Fakes.Provider("good", (c, _) => Fakes.Examine(c, Fakes.Asset("a")));

        var result = await Fakes.Run(broken, good);

        var target = Assert.Single(result.UnresolvedTargets);
        Assert.Equal("broken", target.ProviderName);
        Assert.Equal("provider", target.Kind);
        Assert.Equal("broken", target.Id);
        Assert.Equal(SkipReason.Error, target.Reason);
        Assert.Equal(nameof(InvalidOperationException), target.ErrorCode);
        Assert.Equal("a", Assert.Single(result.Assets).Id);
        Assert.Equal(ScanStatus.Partial, result.Status);
    }

    [Fact]
    public async Task Resolve_failure_after_some_scopes_keeps_those_scopes()
    {
        var provider = new FakeProvider(
            "p",
            [Fakes.Analyzer("x", "vault", (c, _) => Fakes.Examine(c, Fakes.Asset("a")))],
            (_, ct) => FakeProvider.ThenThrow([Fakes.Scope("p", "vault", "v1")], new InvalidOperationException(), ct));

        var result = await Fakes.Run(provider);

        Assert.Single(result.UnresolvedTargets);
        Assert.Single(result.Assets);
    }

    [Fact]
    public async Task Analyzer_failure_keeps_what_was_reported_and_other_pairs_continue()
    {
        var failing = new FakeAnalyzer("failing", ["vault"], (c, _) =>
        {
            c.ResourceExamined();
            c.Report(Fakes.Asset("kept"));
            c.Report(Fakes.Skipped("p", "skipped-before-failure"));
            throw new TimeoutException("secret detail");
        });
        var fine = Fakes.Analyzer("fine", "vault", (c, _) => Fakes.Examine(c, Fakes.Asset("other")));
        var provider = new FakeProvider("p", [failing, fine], [Fakes.Scope("p", "vault", "v1")]);

        var result = await Fakes.Run(provider);

        Assert.Equal(["kept", "other"], result.Assets.Select(a => a.Id));
        Assert.Equal("skipped-before-failure", Assert.Single(result.Skipped).ResourceId);
        var failed = result.Scopes.Single(o => o.AnalyzerId == "failing");
        Assert.Equal(ScopeStatus.Failed, failed.Status);
        Assert.Equal(nameof(TimeoutException), failed.ErrorCode);
        Assert.Equal(1, failed.AssetsFound);
        Assert.Equal(1, failed.ResourcesSkipped);
        Assert.Equal(1, failed.ResourcesExamined);
        Assert.Equal(ScopeStatus.Completed, result.Scopes.Single(o => o.AnalyzerId == "fine").Status);
        Assert.Equal(ScanStatus.Partial, result.Status);
    }

    [Fact]
    public async Task Scan_integrity_exception_stops_the_scan_and_propagates()
    {
        var ran = 0;
        var analyzer = Fakes.Analyzer("a", "vault", (_, _) =>
        {
            if (Interlocked.Increment(ref ran) == 1)
            {
                throw new ScanIntegrityException("a write was attempted");
            }

            return Task.CompletedTask;
        });
        var scopes = Enumerable.Range(0, 5).Select(i => Fakes.Scope("p", "vault", "v" + i)).ToArray();
        var engine = new ScanEngine([new FakeProvider("p", [analyzer], scopes)], new ScanEngineOptions { MaxConcurrentScopes = 1 });

        var ex = await Assert.ThrowsAsync<ScanIntegrityException>(() => engine.RunAsync(cancellationToken: TestContext.Current.CancellationToken));

        Assert.Equal("a write was attempted", ex.Message);
        Assert.Equal(1, Volatile.Read(ref ran));
    }

    [Fact]
    public async Task Scan_integrity_exception_from_scope_resolution_propagates()
    {
        var provider = new FakeProvider(
            "p",
            [Fakes.Analyzer("a", "vault")],
            (_, ct) => FakeProvider.ThenThrow([], new ScanIntegrityException("guard"), ct));

        await Assert.ThrowsAsync<ScanIntegrityException>(() => Fakes.Run(provider));
    }

    [Fact]
    public async Task Cancellation_propagates_as_operation_canceled()
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var provider = Fakes.Provider("p", async (_, token) =>
        {
            entered.SetResult();
            await Task.Delay(Timeout.Infinite, token).ConfigureAwait(false);
        });

        var run = new ScanEngine([provider]).RunAsync(cancellationToken: cts.Token);
        await entered.Task.WaitAsync(TestContext.Current.CancellationToken);
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run);
    }

    [Fact]
    public async Task A_token_that_is_already_cancelled_throws_before_any_analyzer_runs()
    {
        var ran = false;
        var provider = Fakes.Provider("p", (_, _) =>
        {
            ran = true;
            return Task.CompletedTask;
        });
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => new ScanEngine([provider]).RunAsync(cancellationToken: cts.Token));

        Assert.False(ran);
    }
}

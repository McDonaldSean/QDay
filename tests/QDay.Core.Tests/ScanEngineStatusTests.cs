// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Core.Tests;

[Collection(ScanEngineSerial.Name)]
public class ScanEngineStatusTests
{
    [Fact]
    public async Task Zero_scopes_is_nothing_scanned()
    {
        var provider = new FakeProvider("p", [Fakes.Analyzer("a", "vault")], []);

        var result = await Fakes.Run(provider);

        Assert.Equal(ScanStatus.NothingScanned, result.Status);
        Assert.Empty(result.Scopes);
    }

    [Fact]
    public async Task One_scope_skipped_entirely_is_nothing_scanned()
    {
        var provider = Fakes.Provider("p", (c, _) =>
        {
            c.Report(Fakes.Skipped("p", "vault-1"));
            return Task.CompletedTask;
        });

        var result = await Fakes.Run(provider);

        Assert.Equal(ScanStatus.NothingScanned, result.Status);
        Assert.Equal(ScopeStatus.Partial, Assert.Single(result.Scopes).Status);
        Assert.Single(result.Skipped);
    }

    [Fact]
    public async Task One_vault_examined_with_no_assets_is_complete()
    {
        var provider = Fakes.Provider("p", (c, _) => Fakes.Examine(c));

        var result = await Fakes.Run(provider);

        Assert.Equal(ScanStatus.Complete, result.Status);
        Assert.Empty(result.Assets);
        var outcome = Assert.Single(result.Scopes);
        Assert.Equal(ScopeStatus.Completed, outcome.Status);
        Assert.Equal(1, outcome.ResourcesExamined);
        Assert.Equal(0, outcome.AssetsFound);
    }

    [Fact]
    public async Task Examined_and_skipped_scopes_together_are_partial()
    {
        var provider = new FakeProvider(
            "p",
            [
                Fakes.Analyzer("a", "vault", (c, _) =>
                {
                    if (c.Scope.Id == "good")
                    {
                        return Fakes.Examine(c, Fakes.Asset("a1"));
                    }

                    c.Report(Fakes.Skipped("p", "denied", SkipReason.Forbidden));
                    return Task.CompletedTask;
                }),
            ],
            [Fakes.Scope("p", "vault", "good"), Fakes.Scope("p", "vault", "bad")]);

        var result = await Fakes.Run(provider);

        Assert.Equal(ScanStatus.Partial, result.Status);
        Assert.Equal(
            [ScopeStatus.Partial, ScopeStatus.Completed],
            result.Scopes.Select(o => o.Status));
    }

    [Fact]
    public async Task An_unresolved_target_with_examined_resources_is_partial()
    {
        var provider = new FakeProvider(
            "p",
            [Fakes.Analyzer("a", "vault", (c, _) => Fakes.Examine(c))],
            (context, ct) =>
            {
                context.Report(new UnresolvedTarget { ProviderName = "p", Kind = "subscription", Id = "missing", Reason = SkipReason.NotFound });
                return FakeProvider.ToAsync([Fakes.Scope("p", "vault", "v1")], ct);
            });

        var result = await Fakes.Run(provider);

        Assert.Equal(ScanStatus.Partial, result.Status);
        Assert.Equal("missing", Assert.Single(result.UnresolvedTargets).Id);
    }

    [Fact]
    public async Task An_unresolved_target_and_nothing_examined_is_nothing_scanned()
    {
        var provider = new FakeProvider(
            "p",
            [Fakes.Analyzer("a", "vault")],
            (context, _) =>
            {
                context.Report(new UnresolvedTarget { ProviderName = "p", Kind = "subscription", Id = "missing", Reason = SkipReason.Forbidden });
                return FakeProvider.ToAsync([], default);
            });

        var result = await Fakes.Run(provider);

        Assert.Equal(ScanStatus.NothingScanned, result.Status);
    }

    [Fact]
    public async Task A_failed_pair_next_to_an_examined_pair_is_partial()
    {
        var provider = new FakeProvider(
            "p",
            [
                Fakes.Analyzer("fails", "vault", (_, _) => throw new InvalidOperationException()),
                Fakes.Analyzer("works", "vault", (c, _) => Fakes.Examine(c)),
            ],
            [Fakes.Scope("p", "vault", "v1")]);

        var result = await Fakes.Run(provider);

        Assert.Equal(ScanStatus.Partial, result.Status);
    }

    [Fact]
    public async Task Every_pair_failing_is_nothing_scanned()
    {
        var provider = Fakes.Provider("p", (_, _) => throw new InvalidOperationException());

        var result = await Fakes.Run(provider);

        Assert.Equal(ScanStatus.NothingScanned, result.Status);
        Assert.Equal(ScopeStatus.Failed, Assert.Single(result.Scopes).Status);
    }
}

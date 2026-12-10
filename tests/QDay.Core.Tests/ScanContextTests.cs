// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Model;
using QDay.Core.Scanning;

namespace QDay.Core.Tests;

public class ScanContextTests
{
    private const int Calls = 2000;

    [Fact]
    public void AnalyzerContext_accepts_concurrent_reports()
    {
        var context = new AnalyzerContext(Fakes.Scope("p", "vault", "v1"));

        Parallel.For(0, Calls, i =>
        {
            context.Report(Fakes.Asset("asset-" + i));
            context.Report(Fakes.Skipped("p", "res-" + i));
            context.ResourceExamined();
        });

        Assert.Equal(Calls, context.Assets.Count);
        Assert.Equal(Calls, context.Assets.Select(a => a.Id).Distinct(StringComparer.Ordinal).Count());
        Assert.Equal(Calls, context.Skipped.Count);
        Assert.Equal(Calls, context.ResourcesExamined);
    }

    [Fact]
    public void AnalyzerContext_snapshots_do_not_change_afterwards()
    {
        var context = new AnalyzerContext(Fakes.Scope("p", "vault", "v1"));
        context.Report(Fakes.Asset("one"));
        var snapshot = context.Assets;

        context.Report(Fakes.Asset("two"));

        Assert.Single(snapshot);
        Assert.Equal(2, context.Assets.Count);
        Assert.NotNull(context.Logger);
    }

    [Fact]
    public void ScopeResolutionContext_accepts_concurrent_reports()
    {
        var context = new ScopeResolutionContext();

        Parallel.For(0, Calls, i =>
            context.Report(new UnresolvedTarget { ProviderName = "p", Kind = "k", Id = "id-" + i, Reason = SkipReason.NotFound }));

        Assert.Equal(Calls, context.UnresolvedTargets.Count);
        Assert.Equal(Calls, context.UnresolvedTargets.Select(t => t.Id).Distinct(StringComparer.Ordinal).Count());
        Assert.NotNull(context.Logger);
    }

    [Fact]
    public void Contexts_reject_null_reports()
    {
        var analyzerContext = new AnalyzerContext(Fakes.Scope("p", "vault", "v1"));

        Assert.Throws<ArgumentNullException>(() => analyzerContext.Report((CryptoAsset)null!));
        Assert.Throws<ArgumentNullException>(() => analyzerContext.Report((SkippedResource)null!));
        Assert.Throws<ArgumentNullException>(() => new ScopeResolutionContext().Report(null!));
        Assert.Throws<ArgumentNullException>(() => new AnalyzerContext(null!));
    }
}

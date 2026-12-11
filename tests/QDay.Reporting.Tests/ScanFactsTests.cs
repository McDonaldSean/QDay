// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Algorithms;
using QDay.Core.Model;

using static QDay.Reporting.Tests.CsvTestSupport;
using static QDay.Reporting.Tests.JsonTestSupport;

namespace QDay.Reporting.Tests;

public class ScanFactsTests
{
    private static ScanResult Build(ScanStatus status, int skipped, int unresolved, params ScopeStatus[] scopes) =>
        Result(
            skipped: [.. Enumerable.Range(0, skipped).Select(i => Skipped("/s/" + i))],
            unresolved: [.. Enumerable.Range(0, unresolved).Select(_ => Unresolved())]) with
        {
            Status = status,
            Scopes = [.. scopes.Select((s, i) => Outcome(s, Scope("/s/" + i)))],
        };

    [Fact]
    public void Failed_scopes_counts_only_the_outcomes_with_the_status_failed()
    {
        var result = Build(ScanStatus.Partial, 0, 0, ScopeStatus.Completed, ScopeStatus.Failed, ScopeStatus.Partial, ScopeStatus.Failed, ScopeStatus.Unknown, (ScopeStatus)99);

        Assert.Equal(2, ScanFacts.FailedScopes(result));
        Assert.Equal(0, ScanFacts.FailedScopes(Build(ScanStatus.Complete, 0, 0)));
    }

    [Theory]
    [InlineData("", 0)]
    [InlineData("S", 1)]
    [InlineData("S,S,V", 2)]
    [InlineData("V,U,W,T,N,X", 0)]
    [InlineData("S+V,V+S,S+S", 1)]
    public void Quantum_safe_assets_counts_the_assets_whose_worst_algorithm_is_safe(string assets, int expected)
    {
        Assert.Equal(expected, ScanFacts.QuantumSafeAssets(Result(AssetsOf(assets))));
    }

    [Fact]
    public void Quantum_safe_assets_does_not_look_at_the_findings()
    {
        var withFindings = Result([AssetWithSafety("a", QuantumSafety.Vulnerable), AssetWithSafety("b", QuantumSafety.Safe)], [Finding("a"), Finding("a"), Finding("b")]);
        var withoutFindings = withFindings with { Findings = [] };

        Assert.Equal(1, ScanFacts.QuantumSafeAssets(withFindings));
        Assert.Equal(1, ScanFacts.QuantumSafeAssets(withoutFindings));
    }

    // Status, skipped, unresolved, failed scopes, succeeded, incomplete.
    public static TheoryData<ScanStatus, int, int, int, bool, bool> Table() => new()
    {
        { ScanStatus.Complete, 0, 0, 0, true, false },
        { ScanStatus.Complete, 1, 0, 0, true, true },
        { ScanStatus.Complete, 0, 1, 0, true, true },
        { ScanStatus.Complete, 0, 0, 1, false, true },
        { ScanStatus.Partial, 0, 0, 0, true, true },
        { ScanStatus.Partial, 2, 1, 0, true, true },
        { ScanStatus.Partial, 0, 0, 1, false, true },
        { ScanStatus.NothingScanned, 0, 0, 0, false, true },
        { ScanStatus.NothingScanned, 1, 1, 1, false, true },
        { ScanStatus.Unknown, 0, 0, 0, false, true },
        { (ScanStatus)99, 0, 0, 0, false, true },
        { (ScanStatus)(-1), 0, 0, 0, false, true },
    };

    [Theory]
    [MemberData(nameof(Table))]
    public void Succeeded_and_IsIncomplete_follow_the_status_and_what_is_listed(ScanStatus status, int skipped, int unresolved, int failed, bool succeeded, bool incomplete)
    {
        var result = Build(status, skipped, unresolved, [.. Enumerable.Repeat(ScopeStatus.Failed, failed), ScopeStatus.Completed]);

        Assert.Equal(succeeded, ScanFacts.Succeeded(result));
        Assert.Equal(incomplete, ScanFacts.IsIncomplete(result));
    }
}

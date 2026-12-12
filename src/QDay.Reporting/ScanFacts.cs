// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using QDay.Core.Milestones;
using QDay.Core.Model;

namespace QDay.Reporting;

/// <summary>Decides in one place how complete a scan was, for every writer that reports it.</summary>
internal static class ScanFacts
{
    /// <summary>
    /// Counts the scopes of the scan. <see cref="ScanResult.Scopes"/> has one outcome for each (scope, analyzer) pair, so a scope that several analyzers ran on is in it
    /// once for each of them; this counts it once. Two scopes are the same when their provider name, kind and ID are equal, compared ordinally.
    /// </summary>
    internal static int DistinctScopes(ScanResult result)
    {
        var scopes = new HashSet<(string, string, string)>();
        foreach (var outcome in result.Scopes)
        {
            scopes.Add((outcome.Scope.ProviderName, outcome.Scope.Kind, outcome.Scope.Id));
        }

        return scopes.Count;
    }

    /// <summary>Counts the scopes with at least one outcome whose status is <see cref="ScopeStatus.Failed"/>: a scope where any of its analyzers failed is one failed scope.</summary>
    internal static int FailedScopes(ScanResult result)
    {
        var failed = new HashSet<(string, string, string)>();
        foreach (var outcome in result.Scopes)
        {
            if (outcome.Status == ScopeStatus.Failed)
            {
                failed.Add((outcome.Scope.ProviderName, outcome.Scope.Kind, outcome.Scope.Id));
            }
        }

        return failed.Count;
    }

    /// <summary>
    /// Counts the assets of the result that are quantum-safe (<see cref="CryptoAsset.IsQuantumSafe"/>). The count comes from the assets and not
    /// from the findings: an asset that no finding is about is counted like any other.
    /// </summary>
    internal static int QuantumSafeAssets(ScanResult result)
    {
        var safe = 0;
        foreach (var asset in result.Assets)
        {
            if (asset.IsQuantumSafe)
            {
                safe++;
            }
        }

        return safe;
    }

    /// <summary>
    /// Counts the assets that are not quantum-safe and that no dated milestone applies to: an algorithm that QDay does not recognise, a weakened symmetric algorithm, a hybrid.
    /// They are counted apart so that a summary of milestones does not make them look fine.
    /// </summary>
    internal static int NotSafeWithoutMilestone(ScanResult result) => MilestoneCatalog.CountNotSafeWithoutMilestone(result.Assets);

    /// <summary>
    /// The sentence that says what an incomplete scan did not cover, for the summary of a report for people: what could not be read, what could not be resolved and which scopes failed,
    /// each only when there is some, and that it is not counted. A scan whose status is not Complete but that has none of the three still says that it is incomplete.
    /// </summary>
    internal static string IncompleteSentence(ScanResult result)
    {
        var parts = new List<string>();
        if (result.Skipped.Count > 0)
        {
            parts.Add(Count(result.Skipped.Count, "resource", "resources") + " could not be read");
        }

        if (result.UnresolvedTargets.Count > 0)
        {
            parts.Add(Count(result.UnresolvedTargets.Count, "target", "targets") + " could not be resolved");
        }

        var failed = FailedScopes(result);
        if (failed > 0)
        {
            parts.Add(Count(failed, "scope", "scopes") + " failed");
        }

        var list = parts.Count < 3 ? string.Join(" and ", parts) : string.Join(", ", parts.GetRange(0, parts.Count - 1)) + " and " + parts[^1];
        return "The scan is incomplete" + (parts.Count > 0 ? ": " + list + "." : ".") + " What could not be read is not counted below.";
    }

    private static string Count(int count, string one, string many) =>
        count.ToString(System.Globalization.CultureInfo.InvariantCulture) + " " + (count == 1 ? one : many);

    /// <summary>Counts the findings of each priority: Critical, High, Medium, Low, Info, in that order. A priority that is not in the enum is not counted.</summary>
    internal static int[] PriorityCounts(ScanResult result)
    {
        var counts = new int[5];
        foreach (var finding in result.Findings)
        {
            if (finding.Priority is >= FindingPriority.Info and <= FindingPriority.Critical)
            {
                counts[4 - (int)finding.Priority]++;
            }
        }

        return counts;
    }

    /// <summary>The milestones of the catalog with the number of assets of the result that each applies to.</summary>
    internal static IReadOnlyList<MilestoneTally> MilestoneTally(ScanResult result) => MilestoneCatalog.Tally(result.Assets);

    /// <summary>Tells whether the scan ran to the end: its status is Complete or Partial and no scope failed.</summary>
    internal static bool Succeeded(ScanResult result) =>
        result.Status is ScanStatus.Complete or ScanStatus.Partial && FailedScopes(result) == 0;

    /// <summary>Tells whether anything was not covered: the status is not Complete, or a resource was skipped, a target was unresolved or a scope failed.</summary>
    internal static bool IsIncomplete(ScanResult result) =>
        result.Status != ScanStatus.Complete
        || result.Skipped.Count > 0
        || result.UnresolvedTargets.Count > 0
        || FailedScopes(result) > 0;
}

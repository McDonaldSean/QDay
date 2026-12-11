// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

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

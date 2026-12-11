// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Model;

namespace QDay.Reporting;

/// <summary>Decides in one place how complete a scan was, for every writer that reports it.</summary>
internal static class ScanFacts
{
    /// <summary>Counts the scope outcomes whose status is <see cref="ScopeStatus.Failed"/>.</summary>
    internal static int FailedScopes(ScanResult result)
    {
        var failed = 0;
        foreach (var outcome in result.Scopes)
        {
            if (outcome.Status == ScopeStatus.Failed)
            {
                failed++;
            }
        }

        return failed;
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

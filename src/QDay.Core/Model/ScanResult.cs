// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Scoring;

namespace QDay.Core.Model;

/// <summary>The outcome of a scan: assets, findings and what was not covered.</summary>
public sealed record ScanResult
{
    /// <summary>Gets how complete the scan was.</summary>
    public required ScanStatus Status { get; init; }

    /// <summary>Gets when the scan started.</summary>
    public required DateTimeOffset StartedAt { get; init; }

    /// <summary>Gets when the scan finished.</summary>
    public required DateTimeOffset CompletedAt { get; init; }

    /// <summary>Gets the assets, ordered by ID.</summary>
    public required IReadOnlyList<CryptoAsset> Assets { get; init; }

    /// <summary>Gets the findings, ordered by score descending, then rule ID, then asset ID.</summary>
    public required IReadOnlyList<Finding> Findings { get; init; }

    /// <summary>Gets the skipped resources, ordered by provider name, resource ID and reason.</summary>
    public required IReadOnlyList<SkippedResource> Skipped { get; init; }

    /// <summary>
    /// Gets the outcomes, one for each (scope, analyzer) pair, ordered by provider name, scope kind, scope ID and analyzer ID. A scope that several analyzers ran on appears once for each of them,
    /// so the number of scopes is the number of distinct scopes (provider name, kind and ID), not the length of this list.
    /// </summary>
    public required IReadOnlyList<ScopeOutcome> Scopes { get; init; }

    /// <summary>Gets the targets that could not be resolved, ordered by provider name, kind and ID.</summary>
    public required IReadOnlyList<UnresolvedTarget> UnresolvedTargets { get; init; }

    /// <summary>Gets the weights the findings were scored with.</summary>
    public required ScoringWeights Weights { get; init; }

    /// <summary>Tells whether any finding has at least the given priority.</summary>
    /// <param name="threshold">The lowest priority that counts.</param>
    /// <returns><see langword="true"/> when at least one finding is at or above <paramref name="threshold"/>.</returns>
    public bool HasFindingsAtOrAbove(FindingPriority threshold)
    {
        foreach (var finding in Findings)
        {
            if (finding.Priority >= threshold)
            {
                return true;
            }
        }

        return false;
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Algorithms;

namespace QDay.Core.Model;

/// <summary>A quantum-readiness problem on one asset.</summary>
public sealed record Finding
{
    /// <summary>
    /// Gets the ID. A certificate rule gives <c>&lt;RuleId&gt;/&lt;AssetId&gt;</c>. A generic rule gives <c>&lt;RuleId&gt;/&lt;AssetId&gt;/&lt;role&gt;/&lt;algorithm name&gt;</c>, so an asset can have several.
    /// </summary>
    public required string Id { get; init; }

    /// <summary>Gets the rule ID, for example <c>QDAY1001</c>.</summary>
    public required string RuleId { get; init; }

    /// <summary>Gets the short title.</summary>
    public required string Title { get; init; }

    /// <summary>Gets the description.</summary>
    public required string Description { get; init; }

    /// <summary>Gets the ID of the asset the finding is about.</summary>
    public required string AssetId { get; init; }

    /// <summary>Gets the algorithm use that triggered the finding.</summary>
    public required AlgorithmUse Algorithm { get; init; }

    /// <summary>Gets the quantum safety of the algorithm.</summary>
    public required QuantumSafety Safety { get; init; }

    /// <summary>Gets what an attacker could do.</summary>
    public required ExposureType Exposure { get; init; }

    /// <summary>Gets who can fix it.</summary>
    public required Remediability Remediability { get; init; }

    /// <summary>Gets the score, from 0 to 100.</summary>
    public required int Score { get; init; }

    /// <summary>Gets the priority derived from the score.</summary>
    public required FindingPriority Priority { get; init; }

    /// <summary>Gets every score factor applied, in the order they were applied.</summary>
    public required IReadOnlyList<ScoreFactor> Factors { get; init; }
}

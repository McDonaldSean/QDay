// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Scoring;

namespace QDay.Core.Model;

/// <summary>One contribution to a finding's score.</summary>
public sealed record ScoreFactor
{
    /// <summary>Gets the name of the <see cref="ScoringWeights"/> property that produced it.</summary>
    public required string Name { get; init; }

    /// <summary>Gets the points added (negative to subtract).</summary>
    public required int Points { get; init; }

    /// <summary>Gets a plain-language reason.</summary>
    public required string Reason { get; init; }
}

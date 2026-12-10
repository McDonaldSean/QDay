// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Scoring;

namespace QDay.Core.Scanning;

/// <summary>Settings for a <see cref="ScanEngine"/>. The engine copies them when it is created.</summary>
public sealed class ScanEngineOptions
{
    /// <summary>Gets or sets the weights findings are scored with.</summary>
    public ScoringWeights Weights { get; set; } = ScoringWeights.Default;

    /// <summary>Gets or sets the most (scope, analyzer) pairs that run at once. It must be at least 1.</summary>
    public int MaxConcurrentScopes { get; set; } = 4;

    /// <summary>Gets or sets the clock used for timestamps and certificate expiry.</summary>
    public TimeProvider TimeProvider { get; set; } = TimeProvider.System;
}

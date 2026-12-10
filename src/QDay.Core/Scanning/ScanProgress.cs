// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Model;

namespace QDay.Core.Scanning;

/// <summary>A progress report, sent after each (scope, analyzer) pair finishes.</summary>
public sealed record ScanProgress
{
    /// <summary>Gets the number of pairs the scan will run.</summary>
    public required int PairsTotal { get; init; }

    /// <summary>Gets the number of pairs that have finished.</summary>
    public required int PairsCompleted { get; init; }

    /// <summary>Gets the number of assets reported so far, before duplicates are removed.</summary>
    public required int AssetsFound { get; init; }

    /// <summary>Gets the number of resources skipped so far.</summary>
    public required int ResourcesSkipped { get; init; }

    /// <summary>Gets the scope of the pair that just finished.</summary>
    public ScanScope? Scope { get; init; }

    /// <summary>Gets the ID of the analyzer of the pair that just finished.</summary>
    public string? AnalyzerId { get; init; }
}

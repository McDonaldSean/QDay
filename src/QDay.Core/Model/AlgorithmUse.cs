// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using QDay.Core.Algorithms;

namespace QDay.Core.Model;

/// <summary>One algorithm in one role on an asset.</summary>
public sealed record AlgorithmUse
{
    /// <summary>Gets the algorithm.</summary>
    public required CryptoAlgorithm Algorithm { get; init; }

    /// <summary>Gets what the algorithm does for the asset.</summary>
    public required AlgorithmRole Role { get; init; }
}

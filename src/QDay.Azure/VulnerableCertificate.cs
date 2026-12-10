// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Model;

namespace QDay.Azure;

/// <summary>A certificate in a Key Vault that has at least one finding at or above the priority that was asked for.</summary>
public sealed record VulnerableCertificate
{
    /// <summary>Gets the certificate as an asset: its name, its location, its details and its algorithms.</summary>
    public required CryptoAsset Asset { get; init; }

    /// <summary>Gets the findings for the certificate. The list is never empty. It is ordered by score, highest first, then by rule ID.</summary>
    public required IReadOnlyList<Finding> Findings { get; init; }

    /// <summary>Gets the highest score of the <see cref="Findings"/>.</summary>
    public int Score => Findings.Count == 0 ? 0 : Findings.Max(finding => finding.Score);

    /// <summary>Gets the highest priority of the <see cref="Findings"/>.</summary>
    public FindingPriority Priority => Findings.Count == 0 ? FindingPriority.Info : Findings.Max(finding => finding.Priority);
}

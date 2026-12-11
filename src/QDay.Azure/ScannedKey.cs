// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Algorithms;
using QDay.Core.Model;

namespace QDay.Azure;

/// <summary>
/// Is this key safe against a quantum computer? <see cref="IsQuantumSafe"/> and <see cref="Safety"/> answer that for a key that was read from a Key Vault, with everything QDay found about it.
/// <see cref="Priority"/> and <see cref="Score"/> answer "which one first?". It may have no finding: a key that is quantum-safe has none.
/// </summary>
public sealed record ScannedKey
{
    /// <summary>Gets the key as an asset: its name, its location, its algorithm use (one, the most exposed: wrapping, else encryption, else signing) and its properties, which list every permitted operation.</summary>
    public required CryptoAsset Asset { get; init; }

    /// <summary>
    /// Gets the findings for the key. A key has one algorithm use, so it has at most one finding for it (a key that may wrap and may also sign is scored for wrapping). The list is empty when the key has no finding; a key that is quantum-safe has none.
    /// It is ordered by score, highest first, then by rule ID.
    /// </summary>
    public required IReadOnlyList<Finding> Findings { get; init; }

    /// <summary>
    /// Gets the quantum safety of the key, which is <see cref="CryptoAsset.Safety"/> of <see cref="Asset"/>: the safety of its algorithm.
    /// It never comes from <see cref="Findings"/>. It answers "is it safe?", not "which one first?". A key whose type QDay does not recognise is never called safe.
    /// </summary>
    public QuantumSafety Safety => Asset.Safety;

    /// <summary>
    /// Gets a value indicating whether the key is quantum-safe, which is <see cref="CryptoAsset.IsQuantumSafe"/> of <see cref="Asset"/>.
    /// An algorithm that is not recognised is never called safe. It never comes from <see cref="Findings"/>. It answers "is it safe?", not "which one first?".
    /// </summary>
    public bool IsQuantumSafe => Asset.IsQuantumSafe;

    /// <summary>Gets the highest score of the <see cref="Findings"/>, or 0 when there is none. With <see cref="Priority"/> it says which key to migrate first, not whether one is safe.</summary>
    public int Score => Findings.Count == 0 ? 0 : Findings.Max(finding => finding.Score);

    /// <summary>Gets the highest priority of the <see cref="Findings"/>, or <see langword="null"/> when there is none: a key without a finding has nothing to migrate. With <see cref="Score"/> it says which key to migrate first, not whether one is safe.</summary>
    public FindingPriority? Priority => Findings.Count == 0 ? null : Findings.Max(finding => finding.Priority);
}

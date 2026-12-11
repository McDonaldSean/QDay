// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Algorithms;
using QDay.Core.Model;

namespace QDay.Azure;

/// <summary>
/// A certificate that was read from a Key Vault, with everything QDay found about it. It may have no finding: a certificate that is quantum-safe has none.
/// <see cref="IsQuantumSafe"/> and <see cref="Safety"/> answer "is it safe?". <see cref="Priority"/> and <see cref="Score"/> answer "which one first?".
/// </summary>
public sealed record ScannedCertificate
{
    /// <summary>Gets the certificate as an asset: its name, its location, its details and its algorithms.</summary>
    public required CryptoAsset Asset { get; init; }

    /// <summary>
    /// Gets the findings for the certificate. The list is empty when the certificate has no finding; a certificate that is quantum-safe has none.
    /// It is never empty in a result of <see cref="AzureKeyVaultScanner.GetVulnerableCertificatesAsync(AzureKeyVault, FindingPriority, CancellationToken)"/>.
    /// It is ordered by score, highest first, then by rule ID.
    /// </summary>
    public required IReadOnlyList<Finding> Findings { get; init; }

    /// <summary>
    /// Gets the quantum safety of the certificate, which is <see cref="CryptoAsset.Safety"/> of <see cref="Asset"/>: the worst safety of its public-key algorithm and its signature algorithm.
    /// It never comes from <see cref="Findings"/>, so a priority that filtered findings away does not change it. It answers "is it safe?", not "which one first?".
    /// </summary>
    public QuantumSafety Safety => Asset.Safety;

    /// <summary>
    /// Gets a value indicating whether the certificate is quantum-safe, which is <see cref="CryptoAsset.IsQuantumSafe"/> of <see cref="Asset"/>.
    /// A post-quantum key that is signed with a classical algorithm is not safe, and an algorithm that is not recognised is never called safe.
    /// It never comes from <see cref="Findings"/>. It answers "is it safe?", not "which one first?".
    /// </summary>
    public bool IsQuantumSafe => Asset.IsQuantumSafe;

    /// <summary>Gets the highest score of the <see cref="Findings"/>, or 0 when there is none. With <see cref="Priority"/> it says which certificate to migrate first, not whether one is safe.</summary>
    public int Score => Findings.Count == 0 ? 0 : Findings.Max(finding => finding.Score);

    /// <summary>Gets the highest priority of the <see cref="Findings"/>, or <see cref="FindingPriority.Info"/> when there is none. With <see cref="Score"/> it says which certificate to migrate first, not whether one is safe.</summary>
    public FindingPriority Priority => Findings.Count == 0 ? FindingPriority.Info : Findings.Max(finding => finding.Priority);
}

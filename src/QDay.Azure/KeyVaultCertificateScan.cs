// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Model;

namespace QDay.Azure;

/// <summary>
/// What <see cref="AzureKeyVaultScanner.GetCertificatesAsync(AzureKeyVault, CancellationToken)"/> or
/// <see cref="AzureKeyVaultScanner.GetVulnerableCertificatesAsync(AzureKeyVault, FindingPriority, CancellationToken)"/> found in one Key Vault.
/// For <c>GetCertificatesAsync</c>, <see cref="Certificates"/> holds every certificate that was read, and an empty list of a scan whose <see cref="IsComplete"/> is
/// <see langword="true"/> means an empty vault. For <c>GetVulnerableCertificatesAsync</c> it holds only the certificates that have a finding, and an empty list of such a scan
/// means that nothing is of concern. In both cases a vault that refused access has no certificates in the list either, so an empty list says nothing
/// unless <see cref="IsComplete"/> is <see langword="true"/>.
/// </summary>
public sealed record KeyVaultCertificateScan
{
    /// <summary>Gets the vault that was read.</summary>
    public required AzureKeyVault Vault { get; init; }

    /// <summary>
    /// Gets a value indicating whether the vault was read completely: its list was read to the end, nothing stopped the reading, and <see cref="Skipped"/> is empty.
    /// When it is <see langword="false"/>, the vault may hold certificates that are not in <see cref="Certificates"/>, among them certificates of concern.
    /// </summary>
    public required bool IsComplete { get; init; }

    /// <summary>
    /// Gets the number of certificates that were read, including those that <see cref="AzureKeyVaultScanner.GetVulnerableCertificatesAsync(AzureKeyVault, FindingPriority, CancellationToken)"/> left out
    /// because they have no finding or none at the priority that was asked for. After <see cref="AzureKeyVaultScanner.GetCertificatesAsync(AzureKeyVault, CancellationToken)"/> it equals the number of items in <see cref="Certificates"/>.
    /// </summary>
    public required int CertificatesExamined { get; init; }

    /// <summary>
    /// Gets the certificates, highest score first, then by name (ordinal). After <see cref="AzureKeyVaultScanner.GetCertificatesAsync(AzureKeyVault, CancellationToken)"/> it holds every certificate that was read,
    /// so those without a finding come last. After <see cref="AzureKeyVaultScanner.GetVulnerableCertificatesAsync(AzureKeyVault, FindingPriority, CancellationToken)"/> it holds the certificates of concern.
    /// </summary>
    public required IReadOnlyList<ScannedCertificate> Certificates { get; init; }

    /// <summary>Gets what could not be read, with a reason and a short error code for each: the vault itself, or single certificates.</summary>
    public required IReadOnlyList<SkippedResource> Skipped { get; init; }
}

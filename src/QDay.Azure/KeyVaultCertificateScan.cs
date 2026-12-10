// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Model;

namespace QDay.Azure;

/// <summary>
/// What <see cref="AzureKeyVaultScanner.GetVulnerableCertificatesAsync(AzureKeyVault, FindingPriority, CancellationToken)"/> found in one Key Vault.
/// An empty <see cref="Certificates"/> list means that nothing is of concern only when <see cref="IsComplete"/> is <see langword="true"/>:
/// a vault that refused access has no certificates in the list either.
/// </summary>
public sealed record KeyVaultCertificateScan
{
    /// <summary>Gets the vault that was read.</summary>
    public required AzureKeyVault Vault { get; init; }

    /// <summary>
    /// Gets a value indicating whether the vault was read completely: its list was read to the end, nothing stopped the reading, and <see cref="Skipped"/> is empty.
    /// When it is <see langword="false"/>, the vault may hold certificates of concern that are not in <see cref="Certificates"/>.
    /// </summary>
    public required bool IsComplete { get; init; }

    /// <summary>Gets the number of certificates that were read, including those below the priority that was asked for.</summary>
    public required int CertificatesExamined { get; init; }

    /// <summary>Gets the certificates of concern, highest score first, then by name.</summary>
    public required IReadOnlyList<VulnerableCertificate> Certificates { get; init; }

    /// <summary>Gets what could not be read, with a reason and a short error code for each: the vault itself, or single certificates.</summary>
    public required IReadOnlyList<SkippedResource> Skipped { get; init; }
}

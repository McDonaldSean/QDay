// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Model;

namespace QDay.Azure;

/// <summary>
/// What <see cref="AzureKeyVaultScanner.GetCertificatesAsync(AzureKeyVault, CancellationToken)"/> found in one Key Vault.
/// <see cref="Certificates"/> holds every certificate that was read, and an empty list of a scan whose <see cref="IsComplete"/> is
/// <see langword="true"/> means an empty vault. A vault that refused access has no certificates in the list either, so an empty list says nothing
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
    /// Gets the certificates that were read, highest score first, then by name (ordinal), so those without a finding come last.
    /// </summary>
    public required IReadOnlyList<ScannedCertificate> Certificates { get; init; }

    /// <summary>Gets what could not be read, with a reason and a short error code for each: the vault itself, or single certificates.</summary>
    public required IReadOnlyList<SkippedResource> Skipped { get; init; }
}

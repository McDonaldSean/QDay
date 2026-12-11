// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Model;

namespace QDay.Azure;

/// <summary>
/// Which keys of this Key Vault are not safe against a quantum computer? What <see cref="AzureKeyVaultScanner.GetKeysAsync(AzureKeyVault, CancellationToken)"/> found in one vault.
/// <see cref="Keys"/> holds every key that was read, the ones that are not quantum-safe first, in the order to migrate. A key that backs a Key Vault certificate is not in the list: it is
/// reported with its certificate (see <see cref="AzureKeyVaultScanner.GetCertificatesAsync(AzureKeyVault, CancellationToken)"/>) and only counted in <see cref="CertificateKeysSkipped"/>.
/// An empty list of a scan whose <see cref="IsComplete"/> is <see langword="true"/> means a vault without standalone keys; a vault that refused access has no keys in the list either, so an empty list says nothing
/// unless <see cref="IsComplete"/> is <see langword="true"/>.
/// </summary>
public sealed record KeyVaultKeyScan
{
    /// <summary>Gets the vault that was read.</summary>
    public required AzureKeyVault Vault { get; init; }

    /// <summary>
    /// Gets a value indicating whether the keys of the vault were read completely: the list was read to the end, nothing stopped the reading, and <see cref="Skipped"/> is empty.
    /// When it is <see langword="false"/>, the vault may hold keys that are not in <see cref="Keys"/>, among them keys of concern.
    /// </summary>
    public required bool IsComplete { get; init; }

    /// <summary>Gets the number of keys that were read. It equals the number of items in <see cref="Keys"/>. A key that backs a certificate is not counted: see <see cref="CertificateKeysSkipped"/>.</summary>
    public required int KeysExamined { get; init; }

    /// <summary>
    /// Gets the keys, highest score first, then by name (ordinal): the keys that are not quantum-safe come first, in the order to migrate, and a key without a finding comes last.
    /// </summary>
    public required IReadOnlyList<ScannedKey> Keys { get; init; }

    /// <summary>Gets what could not be read, with a reason and a short error code for each: the keys of the vault (type <c>Microsoft.KeyVault/vaults/keys</c> with the resource ID of the vault), or single keys.</summary>
    public required IReadOnlyList<SkippedResource> Skipped { get; init; }

    /// <summary>
    /// Gets the number of keys that were not read because they back a Key Vault certificate. Such a key is the key of that certificate, and the certificate is reported by
    /// <see cref="AzureKeyVaultScanner.GetCertificatesAsync(AzureKeyVault, CancellationToken)"/>, so reading the key too would report the same key twice.
    /// </summary>
    public required int CertificateKeysSkipped { get; init; }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;

using Azure.Security.KeyVault.Certificates;
using Azure.Security.KeyVault.Keys;

using QDay.Azure.Internal;
using QDay.Core.Model;
using QDay.Core.Scoring;

namespace QDay.Azure;

/// <summary>
/// Gives QDay's verdict on the certificates and keys that the Azure Key Vault SDK returns. Add <c>using QDay.Azure;</c> and call <c>IsQuantumSafe()</c> on the result of
/// <c>CertificateClient.GetCertificateAsync</c> or <c>KeyClient.GetKeyAsync</c>.
/// </summary>
/// <remarks>
/// <para>
/// These methods only inspect the object they are given. They send no request and read no secret or private key; the SDK call that produced the object is your own, and
/// it does not go through the read-only guard of <see cref="AzureKeyVaultScanner"/>. The verdict is the one the scanner gives for the same certificate or key (the same
/// code builds it), and the asset ID has the form the scanner uses, <c>https://{vault host}/certificates/{name}</c> or <c>https://{vault host}/keys/{name}</c>. To read a whole vault, use <see cref="AzureKeyVaultScanner"/>.
/// </para>
/// <para>
/// The vault URI, the name and the version come from the properties of the object. A vault URI that is not the URI of a Key Vault, or a name that is not a valid certificate or key name, is refused with an <see cref="ArgumentException"/>.
/// </para>
/// </remarks>
public static class KeyVaultExtensions
{
    private const string CertificateResourceType = "Microsoft.KeyVault/vaults/certificates";
    private const string KeysResourceType = "Microsoft.KeyVault/vaults/keys";

    /// <summary>Is this certificate safe against a quantum computer? It is <see cref="ScannedCertificate.IsQuantumSafe"/> of <see cref="ToScannedCertificate"/>.</summary>
    /// <param name="certificate">The certificate, for example the result of <c>CertificateClient.GetCertificateAsync</c>.</param>
    /// <returns><see langword="true"/> only when every algorithm of the certificate (its public key and its signature) is quantum-safe. An algorithm that QDay does not recognise is never called safe.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="certificate"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">The certificate has no content (<c>Cer</c>), or its vault URI or name is not valid.</exception>
    /// <exception cref="CryptographicException">The content of the certificate cannot be read as a certificate.</exception>
    public static bool IsQuantumSafe(this KeyVaultCertificate certificate) => certificate.ToScannedCertificate().IsQuantumSafe;

    /// <summary>Is this key safe against a quantum computer? It is <see cref="ScannedKey.IsQuantumSafe"/> of <see cref="ToScannedKey"/>.</summary>
    /// <param name="key">The key, for example the result of <c>KeyClient.GetKeyAsync</c>.</param>
    /// <returns><see langword="true"/> only when the algorithm of the key is quantum-safe. A key with no key material, or of a type QDay does not recognise, is never called safe.</returns>
    /// <remarks>The key of a certificate (<c>Properties.Managed</c> is <see langword="true"/>) gets a verdict like any other key. The certificate is the thing to migrate, so judge the certificate too.</remarks>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">The vault URI or the name of the key is not valid.</exception>
    public static bool IsQuantumSafe(this KeyVaultKey key) => key.ToScannedKey().IsQuantumSafe;

    /// <summary>Gives the full verdict on a certificate: the same <see cref="ScannedCertificate"/>, with the same asset and findings, as <see cref="AzureKeyVaultScanner.GetCertificatesAsync(Uri, CancellationToken)"/> gives for it.</summary>
    /// <param name="certificate">The certificate, for example the result of <c>CertificateClient.GetCertificateAsync</c>.</param>
    /// <param name="evaluator">The evaluator that scores the findings, or <see langword="null"/> for the default one.</param>
    /// <returns>The certificate with its verdict and its findings.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="certificate"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">The certificate has no content (<c>Cer</c>), or its vault URI or name is not valid.</exception>
    /// <exception cref="CryptographicException">The content of the certificate cannot be read as a certificate.</exception>
    public static ScannedCertificate ToScannedCertificate(this KeyVaultCertificate certificate, FindingEvaluator? evaluator = null)
    {
        ArgumentNullException.ThrowIfNull(certificate);

        if (certificate.Cer is not { Length: > 0 } cer)
        {
            throw new ArgumentException("The certificate has no content (Cer), so there is nothing to judge. Read it with CertificateClient.GetCertificate.", nameof(certificate));
        }

        var name = certificate.Name;
        if (!VaultNames.IsValidCertificateName(name)
            || name.Equals("issuers", StringComparison.OrdinalIgnoreCase)
            || name.Equals("contacts", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("The name of the certificate is not a valid certificate name.", nameof(certificate));
        }

        var location = LocationOf(certificate.Properties.VaultUri, "certificates", name, CertificateResourceType, nameof(certificate));
        var asset = KeyVaultCertificateAssets.Create(cer, location, name, certificate);
        return KeyVaultVerdicts.Certificate(asset, evaluator ?? new FindingEvaluator());
    }

    /// <summary>Gives the full verdict on a key: the same <see cref="ScannedKey"/>, with the same asset and findings, as <see cref="AzureKeyVaultScanner.GetKeysAsync(Uri, CancellationToken)"/> gives for it.</summary>
    /// <param name="key">The key, for example the result of <c>KeyClient.GetKeyAsync</c>.</param>
    /// <param name="evaluator">The evaluator that scores the findings, or <see langword="null"/> for the default one.</param>
    /// <returns>The key with its verdict and its findings.</returns>
    /// <remarks>
    /// A vault scan leaves out the key of a certificate (<c>Properties.Managed</c> is <see langword="true"/>) and a key with no key material. This method gives a verdict for the key it is given: for the key of a certificate,
    /// the certificate is the thing to migrate, so judge the certificate too; for a key with no key material, the result is the algorithm <c>unknown</c>, which is never safe.
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">The vault URI or the name of the key is not valid.</exception>
    public static ScannedKey ToScannedKey(this KeyVaultKey key, FindingEvaluator? evaluator = null)
    {
        ArgumentNullException.ThrowIfNull(key);

        var name = key.Name;
        if (!VaultNames.IsValidCertificateName(name))
        {
            throw new ArgumentException("The name of the key is not a valid key name.", nameof(key));
        }

        var location = LocationOf(key.Properties.VaultUri, "keys", name, KeysResourceType, nameof(key));
        var asset = KeyVaultKeyAssets.Create(key, name, location);
        return KeyVaultVerdicts.Key(asset, evaluator ?? new FindingEvaluator());
    }

    // The location in the form the scanner gives it for a vault that was scanned by its URI: the scope and the parent are the vault host.
    private static AssetLocation LocationOf(Uri? vaultUri, string collection, string name, string resourceType, string parameterName)
    {
        if (!VaultNames.TryParseVaultUriShape(vaultUri, out var host))
        {
            throw new ArgumentException("The vault URI of the object is not the URI of a Key Vault.", parameterName);
        }

        return new AssetLocation
        {
            ProviderId = "azure",
            ResourceId = "https://" + host + "/" + collection + "/" + name,
            ResourceType = resourceType,
            ScopeId = "https://" + host,
            ParentResourceId = "https://" + host,
        };
    }
}

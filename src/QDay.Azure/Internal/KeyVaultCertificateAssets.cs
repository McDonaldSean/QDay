// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Security.Cryptography;

using Azure.Security.KeyVault.Certificates;

using QDay.Core.Certificates;
using QDay.Core.Model;

namespace QDay.Azure.Internal;

/// <summary>
/// Turns the public part of a Key Vault certificate into a <see cref="CryptoAsset"/>. The vault scan and the extension methods of <see cref="KeyVaultExtensions"/> both use it,
/// so that one certificate gets the same asset whichever way it was read. The <c>azure.keyVault.version</c> property is set only for a version of exactly 32 hexadecimal digits, and
/// <c>azure.keyVault.issuer</c> only for an issuer name of 1 to 256 characters without a control character, because both come from the service.
/// </summary>
internal static class KeyVaultCertificateAssets
{
    private const int MaxIssuerLength = 256;

    /// <summary>Builds the asset of a certificate.</summary>
    /// <param name="cer">The public part of the certificate (DER).</param>
    /// <param name="location">Where the certificate was found.</param>
    /// <param name="name">The name of the certificate. It is already checked to be a valid certificate name.</param>
    /// <param name="certificate">The certificate, for its properties and, when it has one, its policy.</param>
    /// <returns>The asset.</returns>
    /// <exception cref="CryptographicException"><paramref name="cer"/> is not a certificate that can be read.</exception>
    public static CryptoAsset Create(byte[] cer, AssetLocation location, string name, KeyVaultCertificate certificate)
    {
        var asset = CertificateInspector.Inspect(cer, location, name);
        return asset with { Properties = WithVaultProperties(asset.Properties, certificate) };
    }

    private static Dictionary<string, string> WithVaultProperties(IReadOnlyDictionary<string, string> existing, KeyVaultCertificate certificate)
    {
        var properties = new Dictionary<string, string>(existing, StringComparer.Ordinal);

        if (certificate.Properties.Enabled is { } enabled)
        {
            properties["azure.keyVault.enabled"] = enabled.ToString(CultureInfo.InvariantCulture).ToLowerInvariant();
        }

        // Both values come from the service and end up in the asset: they are left out unless they have the expected shape.
        if (certificate.Properties.Version is { } version && VaultNames.IsValidCertificateVersion(version))
        {
            properties["azure.keyVault.version"] = version;
        }

        if ((certificate as KeyVaultCertificateWithPolicy)?.Policy?.IssuerName is { Length: > 0 and <= MaxIssuerLength } issuer && !issuer.Any(char.IsControl))
        {
            properties["azure.keyVault.issuer"] = issuer;
        }

        return properties;
    }
}

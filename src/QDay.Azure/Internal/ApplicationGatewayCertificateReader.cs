// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Microsoft.Extensions.Logging;

using QDay.Core.Certificates;
using QDay.Core.Model;

namespace QDay.Azure.Internal;

/// <summary>What was read from the TLS listener certificates of one Application Gateway.</summary>
internal sealed record ApplicationGatewayReadResult
{
    /// <summary>Gets the certificates that were read, in the order of the certificate names.</summary>
    public required IReadOnlyList<CryptoAsset> Assets { get; init; }

    /// <summary>Gets what could not be read: single certificates.</summary>
    public required IReadOnlyList<SkippedResource> Skipped { get; init; }
}

/// <summary>
/// Turns the TLS listener certificates of one Application Gateway into assets. It does no I/O: what Resource Graph returned is all there is, and the gateway itself is never contacted. It is
/// the one place where a listener certificate is read and where an entry that cannot be read is reported, so that it can be tested with values written in the test.
/// <para>
/// Each entry of <see cref="ApplicationGatewayRecord.Certificates"/> is one of: a certificate (the <c>publicCertData</c> is read, see <see cref="Pkcs7CertificateBundle"/>; the end-entity certificate of the
/// bundle is inspected with <see cref="CertificateInspector"/>, exactly as a Key Vault certificate is), or a skipped entry with <see cref="SkipReason.Unsupported"/> and one of these codes:
/// <c>InvalidCertificateName</c> (the name is not 1 to 80 ASCII letters, digits, underscores, periods or hyphens; its text appears nowhere, and the entry is named by its position in the array: <c>{gateway id}/sslCertificates[3]</c>, which no valid name can collide with), <c>DuplicateCertificateName</c> (a name that an
/// earlier entry has, in any casing), <c>HeldInKeyVault</c> (no <c>publicCertData</c>, but a Key Vault secret: the certificate is reported by the Key Vault scan when that vault can be read),
/// <c>NoCertificateContent</c> (neither), the codes of <see cref="Pkcs7CertificateBundle"/> (<c>UnreadableCertificateData</c>, <c>CertificateDataTooLarge</c>, <c>NoCertificateInBundle</c>,
/// <c>TooManyCertificatesInBundle</c>), <c>AmbiguousEndEntity</c> (no single certificate can be chosen as the end entity), <c>NoEndEntity</c> (the bundle has a chain and no end-entity certificate, for example an intermediate and a root) and
/// <c>UnreadableCertificate</c> (none of the certificates can be read, or the chosen one cannot be loaded or inspected).
/// </para>
/// <para>
/// The entries are reported in the order of their names (ordinal), so that the result does not depend on the order in which the service listed them. The asset ID is the ID of the
/// certificate: the ID of the gateway, <c>/sslCertificates/</c> and the name. It is built from the validated gateway ID and the validated name and never taken from the entry.
/// </para>
/// </summary>
internal static class ApplicationGatewayCertificateReader
{
    /// <summary>The resource type of a listener certificate, which is the type of its assets.</summary>
    public const string CertificateResourceType = "Microsoft.Network/applicationGateways/sslCertificates";

    /// <summary>The resource type of a gateway.</summary>
    public const string GatewayResourceType = "Microsoft.Network/applicationGateways";

    /// <summary>The code of an entry that has no <c>publicCertData</c> and names a Key Vault secret.</summary>
    public const string HeldInKeyVaultCode = "HeldInKeyVault";

    private const string ProviderId = "azure";
    private const string InvalidNameForLog = "(invalid)";

    /// <summary>Reads the certificates of one gateway.</summary>
    /// <param name="gateway">The gateway.</param>
    /// <param name="providerName">The name of the provider, for the skipped entries.</param>
    /// <param name="scopeId">The ID of the scope the gateway was found under, which goes on every asset.</param>
    /// <param name="scopeAccountId">The tenant of the scope, used when the gateway's row has none.</param>
    /// <param name="logger">Receives a debug line for each skipped entry, with the gateway name, the certificate name (<c>(invalid)</c> when it is not a valid name), the reason and the code.</param>
    /// <param name="cancellationToken">Cancels the reading between two certificates.</param>
    /// <returns>The assets and the skipped entries.</returns>
    /// <exception cref="OperationCanceledException">The caller cancelled.</exception>
    public static ApplicationGatewayReadResult Read(ApplicationGatewayRecord gateway, string providerName, string scopeId, string? scopeAccountId, ILogger logger, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(gateway);
        ArgumentNullException.ThrowIfNull(providerName);
        ArgumentNullException.ThrowIfNull(scopeId);
        ArgumentNullException.ThrowIfNull(logger);

        var assets = new List<CryptoAsset>();
        var skipped = new List<SkippedResource>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // Valid names first, in order; an entry without a valid name comes last, so that the order does not depend on the service.
        var entries = gateway.Certificates
            .OrderBy(entry => entry.Name is null)
            .ThenBy(entry => entry.Name, StringComparer.Ordinal)
            .ThenBy(entry => entry.Index)
            .ToList();

        foreach (var entry in entries)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (entry.Name is not { } name)
            {
                Skip(InvalidNameForLog, gateway.Id + "/sslCertificates[" + entry.Index.ToString(CultureInfo.InvariantCulture) + "]", "InvalidCertificateName");
                continue;
            }

            var resourceId = gateway.Id + "/sslCertificates/" + name;
            if (!seen.Add(name))
            {
                Skip(name, resourceId, "DuplicateCertificateName");
                continue;
            }

            if (entry.PublicCertData is null)
            {
                Skip(name, resourceId, entry.HasKeyVaultSecret ? HeldInKeyVaultCode : "NoCertificateContent");
                continue;
            }

            if (!TryReadEndEntity(entry.PublicCertData, out var asset, out var code, resourceId, name))
            {
                Skip(name, resourceId, code);
                continue;
            }

            assets.Add(asset);
        }

        return new ApplicationGatewayReadResult { Assets = assets, Skipped = skipped };

        bool TryReadEndEntity(string publicCertData, [NotNullWhen(true)] out CryptoAsset? asset, out string code, string certificateResourceId, string certificateName)
        {
            asset = null;
            if (!Pkcs7CertificateBundle.TryRead(publicCertData, out var encoded, out code))
            {
                return false;
            }

            // Only the certificate that is chosen is loaded: a chain certificate that the platform cannot load does not matter.
            if (!TrySelectEndEntity(encoded, out var endEntity, out code))
            {
                return false;
            }

            var location = new AssetLocation
            {
                ProviderId = ProviderId,
                ResourceId = certificateResourceId,
                ResourceType = CertificateResourceType,
                AccountId = gateway.TenantId ?? scopeAccountId,
                ScopeId = scopeId,
                ParentResourceId = gateway.Id,
                Region = gateway.Location,
            };

            try
            {
                using var certificate = X509CertificateLoader.LoadCertificate(endEntity.Der);
                asset = CertificateInspector.Inspect(certificate, location, gateway.Name + "/" + certificateName);
                code = string.Empty;
                return true;
            }
            catch (CryptographicException)
            {
                code = "UnreadableCertificate";
                return false;
            }
        }

        void Skip(string name, string resourceId, string code)
        {
            skipped.Add(new SkippedResource
            {
                ProviderName = providerName,
                ResourceId = resourceId,
                ResourceType = CertificateResourceType,
                Reason = SkipReason.Unsupported,
                ErrorCode = code,
            });

            AzureLog.ApplicationGatewayCertificateSkipped(logger, gateway.Name, name, SkipReason.Unsupported, code);
        }
    }

    // The end-entity certificate of a bundle:
    // 1. Of the certificates that can be read (a chain certificate that cannot be read is left out), the candidates are those that issue no other certificate of the bundle: no other
    //    certificate has their subject as its issuer. A certificate that appears twice counts once.
    // 2. When more than one candidate is left (a leaf next to a root whose intermediate is missing, or a chain whose names are encoded in different ways), the ones that are a certificate authority
    //    or self-issued are dropped.
    // 3. Exactly one must be left, else the end entity is ambiguous. When the bundle has more than one certificate and that one is a certificate authority (an intermediate and a root, and no
    //    leaf), there is no end entity and nothing is reported. A single certificate alone in a bundle is reported whatever it is, as a self-signed listener certificate is a normal thing.
    // The chosen certificate is the only one that is loaded.
    private static bool TrySelectEndEntity(IReadOnlyList<byte[]> encoded, [NotNullWhen(true)] out BundleCertificate? endEntity, out string code)
    {
        endEntity = null;
        code = "UnreadableCertificate";

        var distinct = new List<BundleCertificate>();
        foreach (var bytes in encoded)
        {
            if (BundleCertificate.TryRead(bytes, out var certificate) && !distinct.Exists(other => other.Der.AsSpan().SequenceEqual(bytes)))
            {
                distinct.Add(certificate);
            }
        }

        if (distinct.Count == 0)
        {
            return false;
        }

        var candidates = distinct.FindAll(candidate => !distinct.Exists(other => !ReferenceEquals(other, candidate) && other.Issuer.AsSpan().SequenceEqual(candidate.Subject)));
        if (candidates.Count > 1)
        {
            candidates = candidates.FindAll(candidate => !candidate.IsCertificateAuthority && !candidate.IsSelfIssued);
        }

        if (candidates.Count != 1)
        {
            code = "AmbiguousEndEntity";
            return false;
        }

        if (distinct.Count > 1 && candidates[0].IsCertificateAuthority)
        {
            code = "NoEndEntity";
            return false;
        }

        endEntity = candidates[0];
        return true;
    }
}

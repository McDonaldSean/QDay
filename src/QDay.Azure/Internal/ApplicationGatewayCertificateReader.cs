// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Diagnostics.CodeAnalysis;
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
/// <c>InvalidCertificateName</c> (the name is not 1 to 80 ASCII letters, digits, underscores, periods or hyphens; its text appears nowhere), <c>DuplicateCertificateName</c> (a name that an
/// earlier entry has, in any casing), <c>HeldInKeyVault</c> (no <c>publicCertData</c>, but a Key Vault secret: the certificate is reported by the Key Vault scan when that vault can be read),
/// <c>NoCertificateContent</c> (neither), the codes of <see cref="Pkcs7CertificateBundle"/> (<c>UnreadableCertificateData</c>, <c>CertificateDataTooLarge</c>, <c>NoCertificateInBundle</c>,
/// <c>TooManyCertificatesInBundle</c>), <c>AmbiguousEndEntity</c> (the bundle has more than one certificate that is not the issuer of another, or none) and <c>UnreadableCertificate</c> (a certificate
/// that cannot be loaded or inspected).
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
            .ToList();

        foreach (var entry in entries)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (entry.Name is not { } name)
            {
                Skip(InvalidNameForLog, gateway.Id + "/sslCertificates", "InvalidCertificateName");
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

            var certificates = new List<X509Certificate2>(encoded.Count);
            try
            {
                foreach (var bytes in encoded)
                {
                    certificates.Add(X509CertificateLoader.LoadCertificate(bytes));
                }

                if (!TrySelectEndEntity(certificates, out var endEntity))
                {
                    code = "AmbiguousEndEntity";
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

                asset = CertificateInspector.Inspect(endEntity, location, gateway.Name + "/" + certificateName);
                code = string.Empty;
                return true;
            }
            catch (CryptographicException)
            {
                code = "UnreadableCertificate";
                return false;
            }
            finally
            {
                foreach (var certificate in certificates)
                {
                    certificate.Dispose();
                }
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

    // The end-entity certificate is the one that is not the issuer of another certificate of the bundle: no other certificate has its subject as its issuer. With one certificate that is the one.
    // A certificate that appears twice counts once. When there is not exactly one such certificate (two leaf certificates, or a ring of issuers) nothing is chosen.
    private static bool TrySelectEndEntity(List<X509Certificate2> certificates, [NotNullWhen(true)] out X509Certificate2? endEntity)
    {
        endEntity = null;

        var distinct = new List<X509Certificate2>();
        foreach (var certificate in certificates)
        {
            if (!distinct.Exists(other => other.RawDataMemory.Span.SequenceEqual(certificate.RawDataMemory.Span)))
            {
                distinct.Add(certificate);
            }
        }

        foreach (var candidate in distinct)
        {
            var issuesAnother = distinct.Exists(other => !ReferenceEquals(other, candidate)
                && other.IssuerName.RawData.AsSpan().SequenceEqual(candidate.SubjectName.RawData));
            if (issuesAnother)
            {
                continue;
            }

            if (endEntity is not null)
            {
                endEntity = null;
                return false;
            }

            endEntity = candidate;
        }

        return endEntity is not null;
    }
}

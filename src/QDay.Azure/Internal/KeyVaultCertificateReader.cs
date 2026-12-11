// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Security.Cryptography;

using Azure.Security.KeyVault.Certificates;

using Microsoft.Extensions.Logging;

using QDay.Core.Certificates;
using QDay.Core.Model;

namespace QDay.Azure.Internal;

/// <summary>One Key Vault to read, with what is already known about it.</summary>
internal sealed record VaultToRead
{
    /// <summary>Gets the vault URI. It has already been checked: it is a vault URI of the configured environment.</summary>
    public required Uri VaultUri { get; init; }

    /// <summary>Gets the scope ID that is put on every asset that is read from the vault.</summary>
    public required string ScopeId { get; init; }

    /// <summary>Gets the Resource Manager ID of the vault, when known.</summary>
    public string? ArmId { get; init; }

    /// <summary>Gets the tenant ID of the vault, when known.</summary>
    public string? TenantId { get; init; }

    /// <summary>Gets the location of the vault, when known.</summary>
    public string? Location { get; init; }

    /// <summary>Gets the public network access setting of the vault (<c>Enabled</c> or <c>Disabled</c>), when known.</summary>
    public string? PublicNetworkAccess { get; init; }
}

/// <summary>What was read from one vault.</summary>
internal sealed record VaultReadResult
{
    /// <summary>Gets the certificates that were read, in the order the vault listed them.</summary>
    public required IReadOnlyList<CryptoAsset> Assets { get; init; }

    /// <summary>Gets what could not be read: the vault itself or single certificates.</summary>
    public required IReadOnlyList<SkippedResource> Skipped { get; init; }

    /// <summary>Gets a value indicating whether the list was read to the end and the vault was not stopped.</summary>
    public required bool Completed { get; init; }
}

/// <summary>
/// Reads the certificates of one Key Vault. The direct scanner and the analyzer of the engine both use it, so that a certificate is read,
/// and a failure is classified, in exactly one place. It reads the public part of the current version of each certificate and nothing else.
/// <para>
/// A name that the vault lists and that is not 1 to 127 ASCII letters, digits or hyphens is skipped without a request (<c>Unsupported</c>,
/// <c>InvalidCertificateName</c>); its text appears in no skipped entry, asset or log line. The <c>azure.keyVault.version</c> property is set only
/// for a version of exactly 32 hexadecimal digits, and <c>azure.keyVault.issuer</c> only for an issuer name of 1 to 256 characters without a control character.
/// </para>
/// <para>
/// The list is read page by page and is de-duplicated: a name that the vault lists twice, in any casing, is read once. The list is cut off, the vault is
/// skipped (<c>Error</c>) and <see cref="VaultReadResult.Completed"/> is <see langword="false"/> when a page links to a continuation that was already followed
/// (<c>RepeatedPagingLink</c>) or when the vault lists more names than the maximum (<c>ListTooLong</c>; more pages than the maximum count too, so that a list of empty pages cannot go on for ever); the names collected so far are still read. An answer
/// that cannot be read (a body that is not JSON, a value of the wrong type, a <c>cer</c> that is not base64) skips the vault when it is the list and the
/// certificate when it is one certificate (<c>Error</c>, <c>UnreadableResponse</c>). Every <c>catch</c> that goes through <see cref="AzureErrors.TryMap"/> has a
/// <c>try</c> block with nothing in it but the SDK call, so that a bug in this class is not taken for a bad answer.
/// </para>
/// <para>
/// Cancellation is decided here and not in <see cref="AzureErrors.TryMap"/>, which does not look at a token: it maps a cancellation as a timeout, whoever cancelled.
/// The first statement of every <c>catch</c> that goes through it is a check of the caller's token, so a caller that cancelled gets an
/// <see cref="OperationCanceledException"/> whatever known failure came back from the request in flight (also an aggregate that ends in a cancellation, which is what
/// the SDK throws when its retries run out), and not a skipped entry. An exception that <see cref="AzureErrors.TryMap"/> does not map (a bug, a refusal of the
/// read-only guard) is thrown as it is, also when the caller cancelled. A refusal of the guard that arrives wrapped in another exception (an integrity failure is found however it is
/// wrapped, see <see cref="AzureErrors.FindIntegrity(Exception)"/>) is rethrown as itself, with its own stack, and not as the wrapper. That is not every bug: <see cref="AzureErrors.TryMap"/> takes an
/// <see cref="InvalidOperationException"/> or an <see cref="ArgumentException"/> for an answer that could not be read. The first statement of every page of the list and of every certificate is a check of the token as
/// well, so that a transport that does not look at the token is not asked for another page or certificate once the caller has cancelled. A request that was answered
/// completely after the caller cancelled may still give its result when it was the last one.
/// </para>
/// </summary>
internal sealed class KeyVaultCertificateReader
{
    private const string ProviderId = "azure";
    private const string VaultResourceType = "Microsoft.KeyVault/vaults";
    private const string CertificateResourceType = "Microsoft.KeyVault/vaults/certificates";
    private const string InvalidNameForLog = "(invalid)";
    private const int MaxIssuerLength = 256;

    /// <summary>The default for the number of certificates a vault may list before the list is cut off.</summary>
    public const int DefaultMaxListedCertificates = 100_000;

    private readonly Func<Uri, CertificateClient> _createClient;
    private readonly string _providerName;
    private readonly int _maxListedCertificates;

    /// <summary>Initializes a new instance of the <see cref="KeyVaultCertificateReader"/> class.</summary>
    /// <param name="clients">The guarded clients.</param>
    /// <param name="maxListedCertificates">The most certificate names (and, as a guard against a list of empty pages, the most pages) a vault may list before the list is cut off and the vault is skipped with <c>ListTooLong</c>. The default is 100,000; a test uses a small one.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxListedCertificates"/> is below 1.</exception>
    public KeyVaultCertificateReader(AzureClientFactory clients, int maxListedCertificates = DefaultMaxListedCertificates)
        : this((clients ?? throw new ArgumentNullException(nameof(clients))).CreateCertificateClient, clients.Settings.ProviderName, maxListedCertificates)
    {
    }

    // For tests: the caller makes the client. Production code uses the other constructor, so that every client comes from the factory and goes through its read-only guard.
    public KeyVaultCertificateReader(Func<Uri, CertificateClient> createClient, string providerName, int maxListedCertificates = DefaultMaxListedCertificates)
    {
        ArgumentNullException.ThrowIfNull(createClient);
        ArgumentNullException.ThrowIfNull(providerName);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxListedCertificates, 1);
        _createClient = createClient;
        _providerName = providerName;
        _maxListedCertificates = maxListedCertificates;
    }

    /// <summary>Reads the certificates of one vault.</summary>
    /// <param name="vault">The vault.</param>
    /// <param name="logger">Receives the log lines. They hold the vault host, the certificate name (<c>(invalid)</c> for a name that is not a valid certificate name), the reason and the error code, and nothing else from the service.</param>
    /// <param name="cancellationToken">Cancels the reading.</param>
    /// <returns>The assets and what was skipped. A failure of the service, the network or the credential is a skipped entry, not an exception.</returns>
    /// <exception cref="OperationCanceledException">The caller cancelled.</exception>
    /// <exception cref="ReadOnlyGuardException">A request was refused by the read-only guard, or the credential was asked for a token for another service.</exception>
    /// <exception cref="InvalidOperationException">The client options that the <c>ConfigureClientOptions</c> callback received were changed afterwards to a state that is not allowed.</exception>
    public async Task<VaultReadResult> ReadAsync(VaultToRead vault, ILogger logger, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(vault);
        ArgumentNullException.ThrowIfNull(logger);

        cancellationToken.ThrowIfCancellationRequested();

        var host = vault.VaultUri.IdnHost;
        var vaultResourceId = vault.ArmId ?? "https://" + host;
        var providerName = _providerName;
        var client = _createClient(vault.VaultUri);

        var assets = new List<CryptoAsset>();
        var skipped = new List<SkippedResource>();
        var vaultSkipped = false;

        // 1. List the names, page by page, so that the list can be stopped. Names that were collected before a failure or a stop are still read.
        // The inner try blocks hold the SDK call and nothing else (see AzureErrors.TryMap).
        var names = new List<string>();
        var listedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var listedTokens = new HashSet<string>(StringComparer.Ordinal);
        var pageCount = 0;
        var listCompleted = false;
        var pages = client.GetPropertiesOfCertificatesAsync(includePending: false, cancellationToken).AsPages().GetAsyncEnumerator(cancellationToken);
        try
        {
            while (true)
            {
                // A transport that does not look at the token must not be asked for another page once the caller has cancelled.
                cancellationToken.ThrowIfCancellationRequested();

                IReadOnlyList<CertificateProperties> page;
                string? nextToken;
                try
                {
                    if (!await pages.MoveNextAsync().ConfigureAwait(false))
                    {
                        listCompleted = true;
                        break;
                    }

                    page = pages.Current.Values;
                    nextToken = pages.Current.ContinuationToken;
                }
                catch (Exception exception) when (AzureErrors.IsWrappedIntegrityFailure(exception))
                {
                    // A refusal of the guard that something wrapped: the caller gets the refusal itself, not the wrapper.
                    AzureErrors.ThrowIntegrityFailure(exception);
                    throw;
                }
                catch (Exception exception) when (AzureErrors.TryMap(exception, out var reason, out var code))
                {
                    // A caller that cancelled gets the cancellation, whatever known failure came back (a torn-down connection throws an IOException, for example).
                    // TryMap does not look at the token, so this is the one place that decides.
                    cancellationToken.ThrowIfCancellationRequested();

                    SkipVault(reason, code);
                    break;
                }

                // A service that never ends its list, with names or without, must not keep the reader for ever.
                var tooLong = ++pageCount > _maxListedCertificates;
                foreach (var properties in page)
                {
                    // A name that the vault lists twice (in any casing) is read once.
                    var listed = properties.Name ?? string.Empty;
                    if (tooLong || !listedNames.Add(listed))
                    {
                        continue;
                    }

                    if (names.Count >= _maxListedCertificates)
                    {
                        tooLong = true;
                        continue;
                    }

                    names.Add(listed);
                }

                if (tooLong)
                {
                    SkipVault(SkipReason.Error, "ListTooLong");
                    break;
                }

                // A link that was followed before would be followed for ever.
                if (!string.IsNullOrEmpty(nextToken) && !listedTokens.Add(nextToken))
                {
                    SkipVault(SkipReason.Error, "RepeatedPagingLink");
                    break;
                }
            }
        }
        finally
        {
            await pages.DisposeAsync().ConfigureAwait(false);
        }

        // 2. Read the certificates, in order.
        var stopped = false;
        foreach (var name in names)
        {
            cancellationToken.ThrowIfCancellationRequested();

            // A name that has not the shape of a certificate name is service-controlled text. It is used nowhere: not in a request, a resource ID or a log line.
            if (!VaultNames.IsValidCertificateName(name))
            {
                SkipCertificate(InvalidNameForLog, "https://" + host + "/certificates", SkipReason.Unsupported, "InvalidCertificateName");
                continue;
            }

            var certificateResourceId = "https://" + host + "/certificates/" + name;

            if (name.Equals("issuers", StringComparison.OrdinalIgnoreCase) || name.Equals("contacts", StringComparison.OrdinalIgnoreCase))
            {
                SkipCertificate(name, certificateResourceId, SkipReason.Unsupported, "ReservedCertificateName");
                continue;
            }

            KeyVaultCertificateWithPolicy certificate;
            try
            {
                var response = await client.GetCertificateAsync(name, cancellationToken).ConfigureAwait(false);
                certificate = response.Value;
            }
            catch (Exception exception) when (AzureErrors.IsWrappedIntegrityFailure(exception))
            {
                // A refusal of the guard that something wrapped: the caller gets the refusal itself, not the wrapper.
                AzureErrors.ThrowIntegrityFailure(exception);
                throw;
            }
            catch (Exception exception) when (AzureErrors.TryMap(exception, out var reason, out var code))
            {
                // A caller that cancelled gets the cancellation, whatever known failure came back.
                cancellationToken.ThrowIfCancellationRequested();

                if (StopsTheVault(reason))
                {
                    SkipVault(reason, code);
                    stopped = true;
                    break;
                }

                SkipCertificate(name, certificateResourceId, reason, code);
                continue;
            }

            if (certificate.Cer is not { Length: > 0 } cer)
            {
                SkipCertificate(name, certificateResourceId, SkipReason.Unsupported, "NoCertificateContent");
                continue;
            }

            var location = new AssetLocation
            {
                ProviderId = ProviderId,
                ResourceId = certificateResourceId,
                ResourceType = CertificateResourceType,
                AccountId = vault.TenantId,
                ScopeId = vault.ScopeId,
                ParentResourceId = vaultResourceId,
                Region = vault.Location,
            };

            CryptoAsset asset;
            try
            {
                asset = CertificateInspector.Inspect(cer, location, name);
            }
            catch (CryptographicException)
            {
                SkipCertificate(name, certificateResourceId, SkipReason.Unsupported, "UnreadableCertificate");
                continue;
            }

            assets.Add(asset with { Properties = WithVaultProperties(asset.Properties, certificate) });
        }

        return new VaultReadResult { Assets = assets, Skipped = skipped, Completed = listCompleted && !stopped };

        void SkipVault(SkipReason reason, string code)
        {
            // A vault is reported once, even when the list failed and a later read stopped it as well.
            if (vaultSkipped)
            {
                return;
            }

            vaultSkipped = true;
            skipped.Add(new SkippedResource
            {
                ProviderName = providerName,
                ResourceId = vaultResourceId,
                ResourceType = VaultResourceType,
                Reason = reason,
                ErrorCode = code,
            });

            AzureLog.VaultSkipped(logger, host, reason, code);
            if (string.Equals(code, "ForbiddenByRbac", StringComparison.OrdinalIgnoreCase)
                && string.Equals(vault.PublicNetworkAccess, "Disabled", StringComparison.OrdinalIgnoreCase))
            {
                AzureLog.PublicNetworkAccessDisabled(logger, host);
            }
        }

        void SkipCertificate(string name, string resourceId, SkipReason reason, string code)
        {
            skipped.Add(new SkippedResource
            {
                ProviderName = providerName,
                ResourceId = resourceId,
                ResourceType = CertificateResourceType,
                Reason = reason,
                ErrorCode = code,
            });

            AzureLog.CertificateSkipped(logger, host, name, reason, code);
        }
    }

    // These reasons say that the next request would fail the same way, so the rest of the vault is not read.
    private static bool StopsTheVault(SkipReason reason) =>
        reason is SkipReason.Throttled or SkipReason.Unreachable or SkipReason.AuthenticationFailed or SkipReason.NetworkDenied;

    private static Dictionary<string, string> WithVaultProperties(IReadOnlyDictionary<string, string> existing, KeyVaultCertificateWithPolicy certificate)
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

        if (certificate.Policy?.IssuerName is { Length: > 0 and <= MaxIssuerLength } issuer && !issuer.Any(char.IsControl))
        {
            properties["azure.keyVault.issuer"] = issuer;
        }

        return properties;
    }
}

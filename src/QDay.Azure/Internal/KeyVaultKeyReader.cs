// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Security.KeyVault.Keys;

using Microsoft.Extensions.Logging;

using QDay.Core.Model;

namespace QDay.Azure.Internal;

/// <summary>What was read from the keys of one vault.</summary>
internal sealed record VaultKeyReadResult
{
    /// <summary>Gets the keys that were read, in the order the vault listed them.</summary>
    public required IReadOnlyList<CryptoAsset> Assets { get; init; }

    /// <summary>Gets what could not be read: the keys of the vault, or single keys.</summary>
    public required IReadOnlyList<SkippedResource> Skipped { get; init; }

    /// <summary>Gets the number of keys that were not read because they back a certificate. The certificate analyzer reports that certificate.</summary>
    public required int CertificateKeysSkipped { get; init; }

    /// <summary>Gets a value indicating whether the list was read to the end and the vault was not stopped.</summary>
    public required bool Completed { get; init; }
}

/// <summary>
/// Reads the keys of one Key Vault, next to <see cref="KeyVaultCertificateReader"/> and in the same way. The direct scanner and the analyzer of the engine both use it, so that a key is read,
/// and a failure is classified, in exactly one place. It reads the public part of the current version of each key and nothing else.
/// <para>
/// A key that the list marks as managed backs a certificate: it is neither read nor reported, because the certificate analyzer reports that certificate. It is only counted
/// (<see cref="VaultKeyReadResult.CertificateKeysSkipped"/>). Every other key is read with <c>GetKeyAsync</c> (the current version). A name that the vault lists and that is not 1 to 127 ASCII letters, digits or
/// hyphens is skipped without a request (<c>Unsupported</c>, <c>InvalidKeyName</c>); its text appears in no skipped entry, asset or log line.
/// </para>
/// <para>
/// A vault whose list cannot be read is skipped as a whole, and the skipped entry has the type <c>Microsoft.KeyVault/vaults/keys</c> and the resource ID of the vault, so that it
/// can be told from the entry of the certificate analyzer, which has the type <c>Microsoft.KeyVault/vaults</c>. A key that cannot be read is a skipped entry of its own, with the same reasons as a certificate
/// (<c>Forbidden</c>, <c>NotFound</c> for a key that was deleted between the list and the read, <c>Throttled</c>, <c>Error</c> with <c>UnreadableResponse</c>) and the rest of the vault is still read; the reasons that say
/// the next request would fail the same way (throttled, unreachable, authentication failed, network denied) stop the vault. The list is paged, de-duplicated and bounded exactly as the list of certificates is
/// (<c>RepeatedPagingLink</c>, <c>ListTooLong</c>).
/// </para>
/// <para>
/// Cancellation, the integrity failures of the read-only guard, and the way an exception that nothing maps is thrown follow the rules of <see cref="KeyVaultCertificateReader"/>: the first statement of every <c>catch</c>
/// that goes through <see cref="AzureErrors.TryMap"/> is a check of the caller's token, and its <c>try</c> block holds nothing but the SDK call.
/// </para>
/// </summary>
internal sealed class KeyVaultKeyReader
{
    private const string ProviderId = "azure";
    private const string KeysResourceType = "Microsoft.KeyVault/vaults/keys";
    private const string InvalidNameForLog = "(invalid)";

    /// <summary>The default for the number of keys a vault may list before the list is cut off.</summary>
    public const int DefaultMaxListedKeys = 100_000;

    private readonly Func<Uri, KeyClient> _createClient;
    private readonly string _providerName;
    private readonly int _maxListedKeys;

    /// <summary>Initializes a new instance of the <see cref="KeyVaultKeyReader"/> class.</summary>
    /// <param name="clients">The guarded clients.</param>
    /// <param name="maxListedKeys">The most key names (and, as a guard against a list of empty pages, the most pages) a vault may list before the list is cut off and the vault is skipped with <c>ListTooLong</c>. The default is 100,000; a test uses a small one.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxListedKeys"/> is below 1.</exception>
    public KeyVaultKeyReader(AzureClientFactory clients, int maxListedKeys = DefaultMaxListedKeys)
        : this((clients ?? throw new ArgumentNullException(nameof(clients))).CreateKeyClient, clients.Settings.ProviderName, maxListedKeys)
    {
    }

    // For tests: the caller makes the client. Production code uses the other constructor, so that every client comes from the factory and goes through its read-only guard.
    public KeyVaultKeyReader(Func<Uri, KeyClient> createClient, string providerName, int maxListedKeys = DefaultMaxListedKeys)
    {
        ArgumentNullException.ThrowIfNull(createClient);
        ArgumentNullException.ThrowIfNull(providerName);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxListedKeys, 1);
        _createClient = createClient;
        _providerName = providerName;
        _maxListedKeys = maxListedKeys;
    }

    /// <summary>Reads the keys of one vault.</summary>
    /// <param name="vault">The vault.</param>
    /// <param name="logger">Receives the log lines. They hold the vault host, the key name (<c>(invalid)</c> for a name that is not a valid key name), the reason and the error code, and nothing else from the service.</param>
    /// <param name="cancellationToken">Cancels the reading.</param>
    /// <returns>The assets and what was skipped. A failure of the service, the network or the credential is a skipped entry, not an exception.</returns>
    /// <exception cref="OperationCanceledException">The caller cancelled.</exception>
    /// <exception cref="ReadOnlyGuardException">A request was refused by the read-only guard, or the credential was asked for a token for another service.</exception>
    /// <exception cref="InvalidOperationException">The client options that the <c>ConfigureClientOptions</c> callback received were changed afterwards to a state that is not allowed.</exception>
    public async Task<VaultKeyReadResult> ReadAsync(VaultToRead vault, ILogger logger, CancellationToken cancellationToken)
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
        var certificateKeys = 0;
        var vaultSkipped = false;

        // 1. List the names, page by page, so that the list can be stopped. Names that were collected before a failure or a stop are still read.
        // The inner try blocks hold the SDK call and nothing else (see AzureErrors.TryMap).
        var names = new List<string>();
        var listedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var listedTokens = new HashSet<string>(StringComparer.Ordinal);
        var pageCount = 0;
        var listedCount = 0;
        var listCompleted = false;
        var pages = client.GetPropertiesOfKeysAsync(cancellationToken).AsPages().GetAsyncEnumerator(cancellationToken);
        try
        {
            while (true)
            {
                // A transport that does not look at the token must not be asked for another page once the caller has cancelled.
                cancellationToken.ThrowIfCancellationRequested();

                IReadOnlyList<KeyProperties> page;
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
                var tooLong = ++pageCount > _maxListedKeys;
                foreach (var properties in page)
                {
                    // A name that the vault lists twice (in any casing) is read once.
                    var listed = properties.Name ?? string.Empty;
                    if (tooLong || !listedNames.Add(listed))
                    {
                        continue;
                    }

                    if (listedCount >= _maxListedKeys)
                    {
                        tooLong = true;
                        continue;
                    }

                    listedCount++;
                    if (properties.Managed == true)
                    {
                        // The key of a certificate: the certificate analyzer reports that certificate. It is counted here and never read.
                        certificateKeys++;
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

        // 2. Read the keys, in order.
        var stopped = false;
        foreach (var name in names)
        {
            cancellationToken.ThrowIfCancellationRequested();

            // A name that has not the shape of a key name is service-controlled text. It is used nowhere: not in a request, a resource ID or a log line.
            if (!VaultNames.IsValidCertificateName(name))
            {
                SkipKey(InvalidNameForLog, "https://" + host + "/keys", SkipReason.Unsupported, "InvalidKeyName");
                continue;
            }

            var keyResourceId = "https://" + host + "/keys/" + name;

            KeyVaultKey key;
            try
            {
                var response = await client.GetKeyAsync(name, cancellationToken: cancellationToken).ConfigureAwait(false);
                key = response.Value;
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

                SkipKey(name, keyResourceId, reason, code);
                continue;
            }

            if (key.Key is null)
            {
                SkipKey(name, keyResourceId, SkipReason.Unsupported, "NoKeyContent");
                continue;
            }

            var location = new AssetLocation
            {
                ProviderId = ProviderId,
                ResourceId = keyResourceId,
                ResourceType = KeysResourceType,
                AccountId = vault.TenantId,
                ScopeId = vault.ScopeId,
                ParentResourceId = vaultResourceId,
                Region = vault.Location,
            };

            assets.Add(KeyVaultKeyAssets.Create(key, name, location));
        }

        return new VaultKeyReadResult { Assets = assets, Skipped = skipped, CertificateKeysSkipped = certificateKeys, Completed = listCompleted && !stopped };

        void SkipVault(SkipReason reason, string code)
        {
            // The keys of a vault are reported once, even when the list failed and a later read stopped it as well.
            if (vaultSkipped)
            {
                return;
            }

            vaultSkipped = true;
            skipped.Add(new SkippedResource
            {
                ProviderName = providerName,
                ResourceId = vaultResourceId,
                ResourceType = KeysResourceType,
                Reason = reason,
                ErrorCode = code,
            });

            AzureLog.KeyVaultSkipped(logger, host, reason, code);
            if (string.Equals(code, "ForbiddenByRbac", StringComparison.OrdinalIgnoreCase)
                && string.Equals(vault.PublicNetworkAccess, "Disabled", StringComparison.OrdinalIgnoreCase))
            {
                AzureLog.PublicNetworkAccessDisabled(logger, host);
            }
        }

        void SkipKey(string name, string resourceId, SkipReason reason, string code)
        {
            skipped.Add(new SkippedResource
            {
                ProviderName = providerName,
                ResourceId = resourceId,
                ResourceType = KeysResourceType,
                Reason = reason,
                ErrorCode = code,
            });

            AzureLog.KeySkipped(logger, host, name, reason, code);
        }
    }

    // These reasons say that the next request would fail the same way, so the rest of the vault is not read.
    private static bool StopsTheVault(SkipReason reason) =>
        reason is SkipReason.Throttled or SkipReason.Unreachable or SkipReason.AuthenticationFailed or SkipReason.NetworkDenied;
}

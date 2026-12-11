// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Runtime.ExceptionServices;

using Microsoft.Extensions.Logging;

using QDay.Core.Model;
using QDay.Core.Scanning;

namespace QDay.Azure.Internal;

/// <summary>
/// The analyzer that the scan engine runs for the Key Vault keys of a <c>subscription</c> scope or of a <c>vault</c> scope, next to <see cref="KeyVaultCertificateAnalyzer"/> and built the same way. It reads each vault with the same
/// <see cref="KeyVaultKeyReader"/> as <see cref="AzureKeyVaultScanner"/>, so that a key is read, and a failure is classified, in one place. A key that backs a certificate is not reported: the certificate analyzer reports that certificate.
/// <para>
/// A <c>vault</c> scope is the one vault of the scope. For a <c>subscription</c> scope the vaults come from the run cache (one Resource Graph query per batch of
/// subscriptions, shared by the whole run, and shared with the certificate analyzer, so the vaults of a run are listed once), minus every vault that is also a <see cref="AzureScanTargetKind.KeyVault"/> target of the provider: such a vault has a scope of its own,
/// so each vault is read once. A row without a usable vault URI is reported as skipped and is never contacted.
/// </para>
/// <para>
/// Everything this analyzer reports as skipped has the resource type <c>Microsoft.KeyVault/vaults/keys</c>, where the certificate analyzer uses <c>Microsoft.KeyVault/vaults</c> for the same vault or scope. A vault that
/// cannot be read is therefore reported once by each analyzer, and a reader can tell from the type which of the two could not be read.
/// </para>
/// <para>
/// At most <see cref="AzureScanOptions.MaxConcurrentVaults"/> vaults of one scope are read at the same time. Each read is caught and kept, and the exception that surfaces is
/// chosen here and not by the framework, in this order, when all reads have ended: first an integrity failure (the exception itself or one hidden anywhere inside another, the lowest
/// vault first) is rethrown with its own stack; else the kept exception of the lowest vault that is not an <see cref="OperationCanceledException"/> (a bug that
/// <see cref="AzureErrors"/> does not know) is rethrown, also when the caller cancelled; else a caller that cancelled gets an <see cref="OperationCanceledException"/>. Once an
/// integrity failure or a cancellation has been seen, a vault that has not been started is not read. The results are reported to the context after all reads have ended, in
/// vault order, so the report does not depend on the order in which the reads ended; nothing is reported when the analysis throws.
/// </para>
/// <para>
/// Cancellation follows the rule of the other callers of <see cref="AzureErrors"/>: a caller that cancelled gets an <see cref="OperationCanceledException"/> for any failure that
/// <see cref="AzureErrors.TryMapOwnCall(Exception, out SkipReason, out string)"/> knows, a refusal of the read-only guard is thrown as it is (also when it is wrapped), an exception that
/// is not mapped (a bug) is thrown as it is also when the caller cancelled (as <see cref="AzureKeyVaultScanner"/> does), and a failure of the discovery that the caller did not cause is a skipped scope.
/// </para>
/// </summary>
internal sealed class KeyVaultKeyAnalyzer : CryptoAnalyzer
{
    /// <summary>The ID of the analyzer.</summary>
    public const string Id = "azure.keyvault.keys";

    private const string SkippedResourceType = "Microsoft.KeyVault/vaults/keys";
    private const string SubscriptionPrefix = "/subscriptions/";

    private readonly AzureClientFactory _clients;
    private readonly KeyVaultKeyReader _reader;
    private readonly object _cacheKey;
    private readonly HashSet<string> _directVaultHosts;
    private readonly AnalyzerDescriptor _descriptor;

    /// <summary>Initializes a new instance of the <see cref="KeyVaultKeyAnalyzer"/> class.</summary>
    /// <param name="clients">The guarded clients. Their settings say which vaults are targets of their own, how many are read at once and which environment it is.</param>
    /// <param name="reader">Reads one vault.</param>
    /// <param name="cacheKey">The key under which the provider keeps the run cache in the <see cref="ScanRunState"/>.</param>
    /// <param name="permissions">The permissions that the analyzer needs, for its descriptor.</param>
    public KeyVaultKeyAnalyzer(AzureClientFactory clients, KeyVaultKeyReader reader, object cacheKey, IReadOnlyList<PermissionRequirement> permissions)
    {
        ArgumentNullException.ThrowIfNull(clients);
        ArgumentNullException.ThrowIfNull(reader);
        ArgumentNullException.ThrowIfNull(cacheKey);
        ArgumentNullException.ThrowIfNull(permissions);

        _clients = clients;
        _reader = reader;
        _cacheKey = cacheKey;

        // The targets are https://{host} in lower case; the hosts of the rows are compared the same way.
        _directVaultHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var target in clients.Settings.Targets)
        {
            if (target is { Kind: AzureScanTargetKind.KeyVault, Id: { } id } && id.StartsWith("https://", StringComparison.Ordinal))
            {
                _directVaultHosts.Add(id["https://".Length..]);
            }
        }

        _descriptor = new AnalyzerDescriptor
        {
            Id = Id,
            DisplayName = "Key Vault keys",
            ResourceTypes = ["Microsoft.KeyVault/vaults/keys"],
            ScopeKinds = ["subscription", "vault"],
            Permissions = permissions,
        };
    }

    /// <inheritdoc/>
    public override AnalyzerDescriptor Descriptor => _descriptor;

    /// <inheritdoc/>
    /// <exception cref="ArgumentException">The scope is not a <c>subscription</c> scope or a <c>vault</c> scope that this provider made.</exception>
    /// <exception cref="OperationCanceledException">The caller cancelled while a request was in flight, and no read left an exception that is not a cancellation.</exception>
    /// <exception cref="ReadOnlyGuardException">A request or a token request was refused by the read-only guard, however it was wrapped. It wins over every other failure, a cancellation included.</exception>
    public override async Task AnalyzeAsync(AnalyzerContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        cancellationToken.ThrowIfCancellationRequested();

        var scope = context.Scope;
        var providerName = _clients.Settings.ProviderName;
        var entries = new List<Entry>();
        SkippedResource? scopeSkipped = null;
        SkippedResource? truncatedSkipped = null;

        if (string.Equals(scope.Kind, "vault", StringComparison.Ordinal))
        {
            if (!Uri.TryCreate(scope.Id, UriKind.Absolute, out var uri) || !VaultNames.TryParseVaultUri(uri, _clients.Settings.Environment, out var host))
            {
                throw new ArgumentException("The scope is not the scope of a Key Vault of the configured environment.", nameof(context));
            }

            entries.Add(new Entry(
                new VaultToRead { VaultUri = new Uri("https://" + host + "/"), ScopeId = scope.Id, TenantId = scope.AccountId },
                null));
        }
        else if (string.Equals(scope.Kind, "subscription", StringComparison.Ordinal))
        {
            if (!scope.Id.StartsWith(SubscriptionPrefix, StringComparison.Ordinal) || !GuidText.TryNormalize(scope.Id[SubscriptionPrefix.Length..], out var subscriptionId))
            {
                throw new ArgumentException("The scope is not the scope of a subscription.", nameof(context));
            }

            var cache = AzureRunCache.GetFor(context.RunState, _cacheKey, _clients, context.Logger);

            // The call is the run cache, which is QDay's own code around an SDK call, so the narrow entry point of the mapping is used (ownCall: true): a bug of QDay (an
            // InvalidOperationException, an ArgumentException) is not taken for a bad answer of the service. MappedCall also decides who cancelled and unwraps a wrapped refusal of the guard.
            var discovery = await MappedCall.RunAsync(() => cache.GetVaultsAsync(subscriptionId, cancellationToken), ownCall: true, cancellationToken).ConfigureAwait(false);
            if (discovery.Failure is { } failure)
            {
                // The vaults of the subscription could not be listed: the scope is reported as skipped, and there is nothing to read.
                scopeSkipped = Skipped(providerName, scope.Id, SkippedResourceType, failure.Reason, failure.Code);
            }
            else
            {
                if (discovery.Value!.Truncated)
                {
                    truncatedSkipped = Skipped(providerName, scope.Id, SkippedResourceType, SkipReason.Error, "ResultTruncated");
                }

                foreach (var row in discovery.Value.Vaults)
                {
                    if (row.VaultUri is null)
                    {
                        // The service gave no usable vault URI: the vault is reported and is never contacted.
                        entries.Add(new Entry(null, Skipped(providerName, row.Id, SkippedResourceType, SkipReason.Unsupported, "InvalidVaultUri")));
                    }
                    else if (!_directVaultHosts.Contains(row.VaultUri.IdnHost))
                    {
                        entries.Add(new Entry(
                            new VaultToRead
                            {
                                VaultUri = row.VaultUri,
                                ScopeId = scope.Id,
                                ArmId = row.Id,
                                TenantId = row.TenantId ?? scope.AccountId,
                                Location = row.Location,
                                PublicNetworkAccess = row.PublicNetworkAccess,
                            },
                            null));
                    }
                }
            }
        }
        else
        {
            throw new ArgumentException("The analyzer handles subscription scopes and vault scopes only.", nameof(context));
        }

        var toRead = new List<VaultToRead>();
        foreach (var entry in entries)
        {
            if (entry.Vault is not null)
            {
                toRead.Add(entry.Vault);
            }
        }

        var results = await ReadVaultsAsync(toRead, context.Logger, cancellationToken).ConfigureAwait(false);

        // Everything is reported only now, after all reads have ended, and in vault order: the report does not depend on the order in which the reads ended.
        if (scopeSkipped is not null)
        {
            context.Report(scopeSkipped);
        }

        if (truncatedSkipped is not null)
        {
            context.Report(truncatedSkipped);
        }

        var next = 0;
        foreach (var entry in entries)
        {
            if (entry.Skipped is not null)
            {
                context.Report(entry.Skipped);
                continue;
            }

            var result = results[next++]!;
            foreach (var asset in result.Assets)
            {
                context.Report(asset);
            }

            foreach (var skipped in result.Skipped)
            {
                context.Report(skipped);
            }

            // A vault that was read completely counts as examined, also when it holds nothing; a vault that was skipped does not.
            if (result.Completed)
            {
                context.ResourceExamined();
            }
        }
    }

    private static SkippedResource Skipped(string providerName, string resourceId, string resourceType, SkipReason reason, string errorCode) => new()
    {
        ProviderName = providerName,
        ResourceId = resourceId,
        ResourceType = resourceType,
        Reason = reason,
        ErrorCode = errorCode,
    };

    // Reads the vaults with at most MaxConcurrentVaults at a time. Each read is caught and kept: neither Parallel.ForEachAsync nor Task.WhenAll decides which exception
    // surfaces, because an integrity failure must not be lost behind another failure that happened to end first. When all reads have ended the order is:
    // 1. an integrity failure (the lowest vault first), 2. else the kept exception of the lowest vault that is not an OperationCanceledException (a bug is not hidden behind
    // a cancellation of the caller: the facade does the same), 3. else the cancellation.
    private async Task<VaultKeyReadResult?[]> ReadVaultsAsync(List<VaultToRead> vaults, ILogger logger, CancellationToken cancellationToken)
    {
        var results = new VaultKeyReadResult?[vaults.Count];
        if (vaults.Count == 0)
        {
            return results;
        }

        var failures = new Exception?[vaults.Count];
        var next = -1;
        var stopped = 0;

        var workers = new Task[Math.Min(_clients.Settings.MaxConcurrentVaults, vaults.Count)];
        for (var i = 0; i < workers.Length; i++)
        {
            // The workers start on the thread pool, so that nothing of a read runs on the caller's SynchronizationContext.
            workers[i] = Task.Run(async () =>
            {
                while (Volatile.Read(ref stopped) == 0 && !cancellationToken.IsCancellationRequested)
                {
                    var index = Interlocked.Increment(ref next);
                    if (index >= vaults.Count)
                    {
                        return;
                    }

                    try
                    {
                        results[index] = await _reader.ReadAsync(vaults[index], logger, cancellationToken).ConfigureAwait(false);
                    }
                    catch (Exception exception)
                    {
                        failures[index] = exception;

                        // After the first integrity failure or cancellation, a vault that has not been started is not read.
                        if (AzureErrors.FindIntegrity(exception) is not null || cancellationToken.IsCancellationRequested)
                        {
                            Volatile.Write(ref stopped, 1);
                        }
                    }
                }
            }, CancellationToken.None);
        }

        await Task.WhenAll(workers).ConfigureAwait(false);

        Exception? bug = null;
        Exception? cancellation = null;
        for (var i = 0; i < failures.Length; i++)
        {
            if (failures[i] is not { } failure)
            {
                continue;
            }

            if (AzureErrors.FindIntegrity(failure) is { } integrity)
            {
                // The refusal itself, with its own stack, whichever vault it came from and whatever ended first.
                ExceptionDispatchInfo.Capture(integrity).Throw();
            }

            if (failure is OperationCanceledException)
            {
                cancellation ??= failure;
            }
            else
            {
                bug ??= failure;
            }
        }

        if (bug is not null)
        {
            // An exception that nothing maps is a bug. It is thrown as it is, also when the caller cancelled, and not hidden behind the cancellation.
            ExceptionDispatchInfo.Capture(bug).Throw();
        }

        if (cancellation is not null || Array.Exists(results, static result => result is null))
        {
            cancellationToken.ThrowIfCancellationRequested();
        }

        if (cancellation is not null)
        {
            ExceptionDispatchInfo.Capture(cancellation).Throw();
        }

        return results;
    }

    private sealed record Entry(VaultToRead? Vault, SkippedResource? Skipped);
}

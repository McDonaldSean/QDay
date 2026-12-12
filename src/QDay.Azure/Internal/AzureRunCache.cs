// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using Microsoft.Extensions.Logging;

using QDay.Core.Scanning;

namespace QDay.Azure.Internal;

/// <summary>The Key Vaults that Resource Graph listed for one subscription.</summary>
internal sealed record VaultDiscovery
{
    /// <summary>Gets the vaults of the subscription, in the order the service returned them.</summary>
    public required IReadOnlyList<VaultRecord> Vaults { get; init; }

    /// <summary>Gets a value indicating whether the query of the batch that the subscription was in may have returned fewer rows than there are.</summary>
    public required bool Truncated { get; init; }
}

/// <summary>The Application Gateways that Resource Graph listed for one subscription.</summary>
internal sealed record ApplicationGatewayDiscovery
{
    /// <summary>Gets the gateways of the subscription, in the order the service returned them.</summary>
    public required IReadOnlyList<ApplicationGatewayRecord> Gateways { get; init; }

    /// <summary>Gets a value indicating whether the query of the batch that the subscription was in may have returned fewer rows than there are.</summary>
    public required bool Truncated { get; init; }
}

/// <summary>
/// What one scan run knows: the tenant lookup, the Resource Graph client above it, the subscriptions that scope resolution produced, and the Key Vaults and Application Gateways of
/// those subscriptions. It belongs to one run (<see cref="ScanRunState"/>) and never to the provider, because a provider is used for many runs, also at the same
/// time, and a failure must not be remembered across runs. Everything here is safe for concurrent callers.
/// <para>
/// The registered subscriptions are split, in the order they were registered, into batches of at most <see cref="MaxSubscriptionsPerBatch"/>. Each batch has one Resource
/// Graph query for the vaults and one for the gateways (<see cref="GetApplicationGatewaysAsync(string, CancellationToken)"/>); each is sent at most once per run, the first time any subscription of the batch is asked for that kind, and is shared by all callers. A subscription that was
/// never registered gets a batch of its own. The query runs on the thread pool and not on a caller's thread, with a cancellation token of its own (see <see cref="SharedWork{T}"/>),
/// and each caller waits for it with its own token: a caller that cancelled gets its cancellation and the query goes on for the others. The callers of a batch are counted: when the
/// last caller that waited for the query has cancelled and the query has not finished, the query is cancelled and forgotten, so that it does not go on sending requests with the
/// credential of callers that have left, and the next caller of the batch starts a new query. That counting, the forgetting and the cancelling happen under the lock, so that no caller
/// can join a query that is being cancelled. A query that has finished is kept for the whole run, whether it succeeded or failed: every caller of the batch gets the same result or the
/// same exception, and the query is not sent again (unlike the tenant lookup, which tries again after a failure). Only a query that was cancelled because nobody waited is forgotten.
/// </para>
/// </summary>
internal sealed class AzureRunCache
{
    /// <summary>The most subscriptions that one Resource Graph query names.</summary>
    public const int MaxSubscriptionsPerBatch = 100;

    private readonly Lock _gate = new();
    private readonly ILogger _logger;
    private readonly List<Batch> _batches = [];
    private readonly Dictionary<string, Batch> _batchOf = new(StringComparer.Ordinal);

    /// <summary>Initializes a new instance of the <see cref="AzureRunCache"/> class.</summary>
    /// <param name="clients">The guarded clients. The cache makes its own <see cref="TenantCache"/> and <see cref="ResourceGraphClient"/> from them.</param>
    /// <param name="logger">Receives the log lines about the vaults and gateways that were found and the rows that were dropped.</param>
    public AzureRunCache(AzureClientFactory clients, ILogger logger)
    {
        ArgumentNullException.ThrowIfNull(clients);
        ArgumentNullException.ThrowIfNull(logger);

        Environment = clients.Settings.Environment;
        ResourceGraph = new ResourceGraphClient(new TenantCache(clients.ArmClient), clients.Settings.ResourceGraphPageSize);
        VaultCertificates = new GatewayVaultCertificates(clients);
        _logger = logger;
    }

    /// <summary>Gets the Resource Graph client of the run. It shares the tenant lookup of the run.</summary>
    public ResourceGraphClient ResourceGraph { get; }

    /// <summary>Gets the reader of the certificates that Application Gateway listener certificates take from a vault. It keeps what it read for the whole run.</summary>
    public GatewayVaultCertificates VaultCertificates { get; }

    private ResolvedEnvironment Environment { get; }

    /// <summary>Returns the cache of a run, creating it the first time it is asked for. Every context of the run sees the same one.</summary>
    /// <param name="runState">The state of the run.</param>
    /// <param name="key">The key that the provider owns. It is compared by reference.</param>
    /// <param name="clients">The guarded clients of the provider.</param>
    /// <param name="logger">The logger the cache gets when it is created.</param>
    /// <returns>The cache.</returns>
    public static AzureRunCache GetFor(ScanRunState runState, object key, AzureClientFactory clients, ILogger logger)
    {
        ArgumentNullException.ThrowIfNull(runState);
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(clients);
        ArgumentNullException.ThrowIfNull(logger);

        return runState.GetOrAdd(key, () => new AzureRunCache(clients, logger));
    }

    /// <summary>
    /// Registers the subscriptions that scope resolution produced, so that their vaults are listed in batches. An ID that is already registered is ignored.
    /// An ID joins the batch that was started last when that batch has room and its query has not been sent yet; otherwise it starts a new batch.
    /// </summary>
    /// <param name="subscriptionIds">The subscription IDs, GUIDs in lower case.</param>
    public void RegisterSubscriptions(IEnumerable<string> subscriptionIds)
    {
        ArgumentNullException.ThrowIfNull(subscriptionIds);

        lock (_gate)
        {
            foreach (var id in subscriptionIds)
            {
                if (!GuidText.TryNormalize(id, out var normalized) || _batchOf.ContainsKey(normalized))
                {
                    continue;
                }

                var last = _batches.Count > 0 ? _batches[^1] : null;
                if (last is null || last.QuerySent || last.SubscriptionIds.Count >= MaxSubscriptionsPerBatch)
                {
                    last = new Batch();
                    _batches.Add(last);
                }

                last.SubscriptionIds.Add(normalized);
                _batchOf[normalized] = last;
            }
        }
    }

    /// <summary>
    /// Returns the Key Vaults of one subscription: the rows of its batch whose subscription is this one. The first call for any subscription of a batch sends the query.
    /// </summary>
    /// <param name="subscriptionId">The subscription ID, a GUID written with hyphens.</param>
    /// <param name="cancellationToken">Stops the wait of this caller. The query itself is shared and goes on, unless this was the last caller that waited for it.</param>
    /// <returns>The vaults, and whether the answer of the batch may be incomplete.</returns>
    /// <exception cref="ArgumentException"><paramref name="subscriptionId"/> is not a GUID in the <c>D</c> format.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled. The cancellation of the shared work's own token never reaches a caller that is still waiting. A cancellation that the request itself raises (a timeout of the transport) reaches every waiter as the failure of the request, as an <see cref="OperationCanceledException"/> that does not carry the caller's token, and the callers of the cache map it as a timeout.</exception>
    public Task<VaultDiscovery> GetVaultsAsync(string subscriptionId, CancellationToken cancellationToken)
    {
        if (!GuidText.TryNormalize(subscriptionId, out var normalized))
        {
            throw new ArgumentException("The subscription ID must be a GUID written with hyphens.", nameof(subscriptionId));
        }

        cancellationToken.ThrowIfCancellationRequested();

        Batch batch;
        SharedWork<BatchResult> query;
        lock (_gate)
        {
            if (!_batchOf.TryGetValue(normalized, out var found))
            {
                // A subscription that was never registered gets a batch of its own.
                found = new Batch();
                found.SubscriptionIds.Add(normalized);
                _batches.Add(found);
                _batchOf[normalized] = found;
            }

            batch = found;

            // The query is started on the thread pool, never on the caller's thread, so that it cannot capture the caller's SynchronizationContext. It is kept also when it
            // failed: every caller of the batch gets the same exception, and the query is not sent again. It is not kept when it was cancelled because nobody waited (Leave).
            if (batch.Query is null)
            {
                var ids = batch.SubscriptionIds.ToArray();
                batch.Query = SharedWork<BatchResult>.Start(token => RunBatchAsync(ids, token));
            }

            query = batch.Query;
            query.Join();
        }

        return SelectAsync(batch, query, normalized, cancellationToken);
    }

    private async Task<VaultDiscovery> SelectAsync(Batch batch, SharedWork<BatchResult> query, string subscriptionId, CancellationToken cancellationToken)
    {
        BatchResult result;
        try
        {
            result = await query.Completion.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // This caller left because its own token was cancelled. Counting out, forgetting and cancelling happen under the lock, so that no caller can join a query that is being cancelled.
            // This must be the same lock that Join runs under (GetVaultsAsync). No test can show it: the window is a few instructions wide, so this comment is the only guard.
            lock (_gate)
            {
                if (query.Leave())
                {
                    if (ReferenceEquals(batch.Query, query))
                    {
                        batch.Query = null;
                    }

                    query.Cancel();
                }
            }

            throw;
        }

        var vaults = new List<VaultRecord>();
        foreach (var vault in result.Vaults)
        {
            if (string.Equals(vault.SubscriptionId, subscriptionId, StringComparison.Ordinal))
            {
                vaults.Add(vault);
            }
        }

        return new VaultDiscovery { Vaults = vaults, Truncated = result.Truncated };
    }

    /// <summary>
    /// Returns the Application Gateways of one subscription: the rows of its batch whose subscription is this one. It works exactly like <see cref="GetVaultsAsync(string, CancellationToken)"/>, with a query of its own:
    /// the first call for any subscription of a batch sends the gateway query of the batch, once per run, and every caller of the batch shares it.
    /// </summary>
    /// <param name="subscriptionId">The subscription ID, a GUID written with hyphens.</param>
    /// <param name="cancellationToken">Stops the wait of this caller. The query itself is shared and goes on, unless this was the last caller that waited for it.</param>
    /// <returns>The gateways, and whether the answer of the batch may be incomplete.</returns>
    /// <exception cref="ArgumentException"><paramref name="subscriptionId"/> is not a GUID in the <c>D</c> format.</exception>
    /// <exception cref="OperationCanceledException">The same as for <see cref="GetVaultsAsync(string, CancellationToken)"/>.</exception>
    public Task<ApplicationGatewayDiscovery> GetApplicationGatewaysAsync(string subscriptionId, CancellationToken cancellationToken)
    {
        if (!GuidText.TryNormalize(subscriptionId, out var normalized))
        {
            throw new ArgumentException("The subscription ID must be a GUID written with hyphens.", nameof(subscriptionId));
        }

        cancellationToken.ThrowIfCancellationRequested();

        Batch batch;
        SharedWork<GatewayBatchResult> query;
        lock (_gate)
        {
            if (!_batchOf.TryGetValue(normalized, out var found))
            {
                found = new Batch();
                found.SubscriptionIds.Add(normalized);
                _batches.Add(found);
                _batchOf[normalized] = found;
            }

            batch = found;

            if (batch.GatewayQuery is null)
            {
                var ids = batch.SubscriptionIds.ToArray();
                batch.GatewayQuery = SharedWork<GatewayBatchResult>.Start(token => RunGatewayBatchAsync(ids, token));
            }

            query = batch.GatewayQuery;
            query.Join();
        }

        return SelectGatewaysAsync(batch, query, normalized, cancellationToken);
    }

    private async Task<ApplicationGatewayDiscovery> SelectGatewaysAsync(Batch batch, SharedWork<GatewayBatchResult> query, string subscriptionId, CancellationToken cancellationToken)
    {
        GatewayBatchResult result;
        try
        {
            result = await query.Completion.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // The same rule as in SelectAsync: counting out, forgetting and cancelling happen under the lock that Join runs under.
            lock (_gate)
            {
                if (query.Leave())
                {
                    if (ReferenceEquals(batch.GatewayQuery, query))
                    {
                        batch.GatewayQuery = null;
                    }

                    query.Cancel();
                }
            }

            throw;
        }

        var gateways = new List<ApplicationGatewayRecord>();
        foreach (var gateway in result.Gateways)
        {
            if (string.Equals(gateway.SubscriptionId, subscriptionId, StringComparison.Ordinal))
            {
                gateways.Add(gateway);
            }
        }

        return new ApplicationGatewayDiscovery { Gateways = gateways, Truncated = result.Truncated };
    }

    private async Task<GatewayBatchResult> RunGatewayBatchAsync(string[] subscriptionIds, CancellationToken cancellationToken)
    {
        var rows = await ResourceGraph.QueryAsync(ResourceGraphQueries.ApplicationGateways, subscriptionIds, cancellationToken).ConfigureAwait(false);

        var gateways = new List<ApplicationGatewayRecord>(rows.Rows.Count);
        var dropped = 0;
        foreach (var row in rows.Rows)
        {
            if (ApplicationGatewayRecord.TryRead(row, out var record))
            {
                gateways.Add(record);
            }
            else
            {
                dropped++;
            }
        }

        if (dropped > 0)
        {
            AzureLog.RowsDropped(_logger, dropped);
        }

        AzureLog.ApplicationGatewaysDiscovered(_logger, gateways.Count, subscriptionIds.Length);

        return new GatewayBatchResult(gateways, rows.Truncated);
    }

    // The query of one batch. It runs with the token of the query, which is cancelled when the last caller that waited for it has cancelled; it is not the token of any caller.
    private async Task<BatchResult> RunBatchAsync(string[] subscriptionIds, CancellationToken cancellationToken)
    {
        var rows = await ResourceGraph.QueryAsync(ResourceGraphQueries.Vaults, subscriptionIds, cancellationToken).ConfigureAwait(false);

        var vaults = new List<VaultRecord>(rows.Rows.Count);
        var dropped = 0;
        foreach (var row in rows.Rows)
        {
            if (VaultRecord.TryRead(row, Environment, out var record))
            {
                vaults.Add(record);
            }
            else
            {
                dropped++;
            }
        }

        if (dropped > 0)
        {
            AzureLog.RowsDropped(_logger, dropped);
        }

        AzureLog.VaultsDiscovered(_logger, vaults.Count, subscriptionIds.Length);

        return new BatchResult(vaults, rows.Truncated);
    }

    private sealed record BatchResult(IReadOnlyList<VaultRecord> Vaults, bool Truncated);

    private sealed record GatewayBatchResult(IReadOnlyList<ApplicationGatewayRecord> Gateways, bool Truncated);

    private sealed class Batch
    {
        public List<string> SubscriptionIds { get; } = [];

        // Set under the lock, the first time any subscription of the batch is asked for, and set to null again under the lock when the query was cancelled because nobody waited.
        public SharedWork<BatchResult>? Query { get; set; }

        // The same for the query of the Application Gateways of the batch, which is sent on its own, the first time a gateway analyzer asks.
        public SharedWork<GatewayBatchResult>? GatewayQuery { get; set; }

        // True once any query of the batch has been started: the batch then keeps its subscriptions, so that every query of the run is about the same ones.
        public bool QuerySent => Query is not null || GatewayQuery is not null;
    }
}

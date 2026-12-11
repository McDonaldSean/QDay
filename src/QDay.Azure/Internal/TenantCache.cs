// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.ResourceManager;
using Azure.ResourceManager.Resources;

namespace QDay.Azure.Internal;

/// <summary>
/// Finds the tenant that Resource Graph queries are sent through, once. Listing tenants is the only public way to get a
/// <see cref="TenantResource"/>. Only a successful result is kept: a failure goes to the caller and is tried again next time.
/// One instance belongs to one scanner or one scan run, never to a provider, so that a failure is not remembered across runs.
/// </summary>
internal sealed class TenantCache
{
    private readonly ArmClient _client;
    private readonly Lock _gate = new();
    private SharedWork<TenantResource>? _pending;

    /// <summary>Initializes a new instance of the <see cref="TenantCache"/> class.</summary>
    /// <param name="client">The Resource Manager client.</param>
    public TenantCache(ArmClient client)
    {
        ArgumentNullException.ThrowIfNull(client);
        _client = client;
    }

    /// <summary>
    /// Returns the first tenant the credential can see. Concurrent callers share one request. The request itself is not tied to one caller's
    /// cancellation token, so that a caller who gives up does not fail the others; each caller stops waiting when its own token is cancelled.
    /// The request is started on the thread pool, never on the caller's thread, so that it cannot capture the caller's <see cref="SynchronizationContext"/>:
    /// a caller that blocks on the scanner from a context that runs one piece of work at a time must not deadlock.
    /// The request has a token of its own, and the callers are counted: when the last caller that waited for it has given up (its own token was cancelled) while the
    /// request is still in flight, the request is cancelled and forgotten, so that it does not go on with the credential of a caller that has left, and the next caller starts a new one.
    /// The cancellation of the shared work's own token never reaches a caller that is still waiting; a cancellation that the request itself raises (a timeout of the transport) reaches every
    /// waiter as the failure of the request, as an <see cref="OperationCanceledException"/> that does not carry the caller's token, and the callers of the cache map it as a timeout.
    /// A caller whose token is cancelled while the request is in flight stops waiting and gets the cancellation. What the request does after that
    /// is not reported to that caller, also when the read-only guard then refuses it: a failed request is not kept, so the next caller starts it
    /// again and gets its failure.
    /// </summary>
    /// <param name="cancellationToken">Stops the wait of this caller.</param>
    /// <returns>The tenant.</returns>
    /// <exception cref="InvalidDataException">The service listed no tenant.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public Task<TenantResource> GetAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        SharedWork<TenantResource> load;
        lock (_gate)
        {
            // A failed request is not kept: the next caller starts a new one.
            if (_pending is null || (_pending.Completion.IsCompleted && !_pending.Completion.IsCompletedSuccessfully))
            {
                // The load starts on the thread pool: nothing of it may run on, or be posted to, the caller's SynchronizationContext.
                _pending = SharedWork<TenantResource>.Start(LoadAsync);
            }

            load = _pending;
            load.Join();
        }

        return WaitAsync(load, cancellationToken);
    }

    private async Task<TenantResource> WaitAsync(SharedWork<TenantResource> load, CancellationToken cancellationToken)
    {
        try
        {
            return await load.Completion.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // This caller left because its own token was cancelled. Counting out, forgetting and cancelling happen under the lock, so that no caller can join a request that is being cancelled.
            // This must be the same lock that Join runs under (GetAsync). No test can show it: the window is a few instructions wide, so this comment is the only guard.
            lock (_gate)
            {
                if (load.Leave())
                {
                    if (ReferenceEquals(_pending, load))
                    {
                        _pending = null;
                    }

                    load.Cancel();
                }
            }

            throw;
        }
    }

    private async Task<TenantResource> LoadAsync(CancellationToken cancellationToken)
    {
        await foreach (var tenant in _client.GetTenants().GetAllAsync(cancellationToken).ConfigureAwait(false))
        {
            return tenant;
        }

        throw new InvalidDataException("The credential can see no tenant, so Resource Graph cannot be queried.");
    }
}

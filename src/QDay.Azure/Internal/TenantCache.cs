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
    private readonly object _gate = new();
    private Task<TenantResource>? _pending;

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
    /// A caller whose token is cancelled while the request is in flight stops waiting and gets the cancellation. What the request does after that
    /// is not reported to that caller, also when the read-only guard then refuses it: a failed request is not kept, so the next caller starts it
    /// again and gets its failure.
    /// </summary>
    /// <param name="cancellationToken">Stops the wait of this caller.</param>
    /// <returns>The tenant.</returns>
    /// <exception cref="InvalidDataException">The service listed no tenant.</exception>
    public Task<TenantResource> GetAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        Task<TenantResource> load;
        lock (_gate)
        {
            // A failed request is not kept: the next caller starts a new one.
            if (_pending is null || (_pending.IsCompleted && !_pending.IsCompletedSuccessfully))
            {
                // The load starts on the thread pool: nothing of it may run on, or be posted to, the caller's SynchronizationContext.
                _pending = Task.Run(LoadAsync);
            }

            load = _pending;
        }

        return load.WaitAsync(cancellationToken);
    }

    private async Task<TenantResource> LoadAsync()
    {
        await foreach (var tenant in _client.GetTenants().GetAllAsync(CancellationToken.None).ConfigureAwait(false))
        {
            return tenant;
        }

        throw new InvalidDataException("The credential can see no tenant, so Resource Graph cannot be queried.");
    }
}

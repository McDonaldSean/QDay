// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using QDay.Azure.Internal.Tls;
using QDay.Core.Model;
using QDay.Core.Scanning;

namespace QDay.Azure.Internal;

/// <summary>The two kinds of resource that a TLS probe takes host names from. Each is one Resource Graph query, so that a failure says which of them could not be read.</summary>
internal enum TlsHostSource
{
    /// <summary>App Service and Functions sites.</summary>
    Sites = 0,

    /// <summary>Azure Front Door endpoints.</summary>
    FrontDoorEndpoints = 1,
}

/// <summary>What Resource Graph listed for the TLS probe in one subscription and one kind of resource.</summary>
internal sealed record TlsHostDiscovery
{
    /// <summary>Gets the resources with their host names, in the order the service returned them.</summary>
    public required IReadOnlyList<TlsHostRecord> Resources { get; init; }

    /// <summary>Gets a value indicating whether the query may have returned fewer rows than there are.</summary>
    public required bool Truncated { get; init; }

    /// <summary>Gets how many rows could not be read and were dropped.</summary>
    public int DroppedRows { get; init; }
}

/// <summary>
/// The analyzer that measures which key exchange the TLS endpoints in a <c>subscription</c> scope negotiate. It exists only when <see cref="AzureScanOptions.ProbeTls"/> is on.
/// <para>
/// It connects to the host names of the sites and Front Door endpoints that Resource Graph listed for the subscription, and to no other name. The limits of the probe are these, and each is
/// enforced by the code named: port 443 only, to an address that is not loopback, link-local, multicast or broadcast (<see cref="TlsConnector"/>); one ClientHello per connection and two connections
/// per host, one after the other, with no retry and no second connection to a host that did not answer (<see cref="TlsProbe"/>); at most one record read, of at most 16 KiB, and the connection closed
/// after it; no handshake completed, no key generated or sent, no application data, no redirect followed (nothing is HTTP); one time limit per probe; and at most <see cref="MaxConcurrentHosts"/> hosts at the
/// same time within a scope. This is not an Azure request and does not go through the read-only guard: the one Azure request it makes is the Resource Graph query, which does.
/// </para>
/// <para>
/// A host is reported as an asset when a probe says how it establishes keys (<see cref="TlsKeyExchangeAssets"/>). A host that cannot be measured is a skipped resource with a code, never a finding:
/// a name that does not resolve, a refused or timed-out connection, an alert, a closed connection or a reply that is not TLS. Such a skip makes the scan Partial (exit code 2), like a vault that cannot be read,
/// so that a host that was not measured is never taken for a host that is fine. Nothing is reported until every host of the scope has been probed, so an analysis that throws reports nothing.
/// </para>
/// </summary>
internal sealed class TlsKeyExchangeAnalyzer : CryptoAnalyzer
{
    /// <summary>The ID of the analyzer.</summary>
    public const string Id = "azure.tls.keyexchange";

    /// <summary>The most hosts that are probed at the same time within one scope. The engine runs several scopes at once (<c>ScanEngineOptions.MaxConcurrentScopes</c>), so the product of the two numbers is the bound of the whole scan.</summary>
    public const int MaxConcurrentHosts = 4;

    /// <summary>The most hosts that are probed in one scope. Beyond it the scope is reported as skipped (<c>TooManyHosts</c>) and the first hosts, in order, are probed.</summary>
    public const int MaxHostsPerScope = 1000;

    private const string SubscriptionPrefix = "/subscriptions/";

    private readonly string _providerName;
    private readonly Func<AnalyzerContext, string, TlsHostSource, CancellationToken, Task<TlsHostDiscovery>> _discover;
    private readonly Func<string, TlsOffer, CancellationToken, Task<TlsProbeResult>> _probe;
    private readonly AnalyzerDescriptor _descriptor;

    /// <summary>Initializes a new instance of the <see cref="TlsKeyExchangeAnalyzer"/> class.</summary>
    /// <param name="clients">The guarded clients. Their settings give the provider name.</param>
    /// <param name="cacheKey">The key under which the provider keeps the run cache in the <see cref="ScanRunState"/>.</param>
    /// <param name="permissions">The permissions that the analyzer needs, for its descriptor.</param>
    public TlsKeyExchangeAnalyzer(AzureClientFactory clients, object cacheKey, IReadOnlyList<PermissionRequirement> permissions)
        : this(ProviderNameOf(clients), DiscoveryFrom(clients, cacheKey), ProbeWith(TlsConnector.ConnectAsync), permissions)
    {
    }

    // For tests: the caller says where the hosts come from and how a host is probed. Production code uses the other constructor.
    internal TlsKeyExchangeAnalyzer(
        string providerName,
        Func<AnalyzerContext, string, TlsHostSource, CancellationToken, Task<TlsHostDiscovery>> discover,
        Func<string, TlsOffer, CancellationToken, Task<TlsProbeResult>> probe,
        IReadOnlyList<PermissionRequirement> permissions)
    {
        ArgumentNullException.ThrowIfNull(providerName);
        ArgumentNullException.ThrowIfNull(discover);
        ArgumentNullException.ThrowIfNull(probe);
        ArgumentNullException.ThrowIfNull(permissions);

        _providerName = providerName;
        _discover = discover;
        _probe = probe;
        _descriptor = new AnalyzerDescriptor
        {
            Id = Id,
            DisplayName = "TLS key exchange",
            ResourceTypes = [TlsKeyExchangeAssets.ResourceType],
            ScopeKinds = ["subscription"],
            Permissions = permissions,
        };
    }

    /// <inheritdoc/>
    public override AnalyzerDescriptor Descriptor => _descriptor;

    /// <summary>Makes the function that probes a host over a connector: the connection, the hello and the reply, within the time limit and without a retry.</summary>
    /// <param name="connect">Opens the connection.</param>
    /// <returns>The function.</returns>
    internal static Func<string, TlsOffer, CancellationToken, Task<TlsProbeResult>> ProbeWith(TlsConnect connect)
    {
        ArgumentNullException.ThrowIfNull(connect);

        return (host, offer, token) => TlsProbe.RunAsync(connect, host, offer, TlsProbe.DefaultTimeout, TimeProvider.System, token);
    }

    private static string ProviderNameOf(AzureClientFactory clients)
    {
        ArgumentNullException.ThrowIfNull(clients);
        return clients.Settings.ProviderName;
    }

    private static Func<AnalyzerContext, string, TlsHostSource, CancellationToken, Task<TlsHostDiscovery>> DiscoveryFrom(AzureClientFactory clients, object cacheKey)
    {
        ArgumentNullException.ThrowIfNull(clients);
        ArgumentNullException.ThrowIfNull(cacheKey);

        return async (context, subscriptionId, source, cancellationToken) =>
        {
            // One request for each kind of resource: a Resource Graph query over this subscription, through the same guarded client as the other queries.
            var cache = AzureRunCache.GetFor(context.RunState, cacheKey, clients, context.Logger);
            var rows = await cache.ResourceGraph.QueryAsync(source == TlsHostSource.Sites ? ResourceGraphQueries.TlsSiteHosts : ResourceGraphQueries.TlsFrontDoorHosts, [subscriptionId], cancellationToken).ConfigureAwait(false);

            var resources = new List<TlsHostRecord>(rows.Rows.Count);
            var dropped = 0;
            foreach (var row in rows.Rows)
            {
                if (TlsHostRecord.TryRead(row, out var record))
                {
                    resources.Add(record);
                }
                else
                {
                    dropped++;
                }
            }

            return new TlsHostDiscovery { Resources = resources, Truncated = rows.Truncated, DroppedRows = dropped };
        };
    }

    /// <inheritdoc/>
    /// <exception cref="ArgumentException">The scope is not a <c>subscription</c> scope that this provider made.</exception>
    /// <exception cref="OperationCanceledException">The caller cancelled while a request or a probe was in flight.</exception>
    /// <exception cref="ReadOnlyGuardException">A request or a token request was refused by the read-only guard, however it was wrapped.</exception>
    public override async Task AnalyzeAsync(AnalyzerContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        cancellationToken.ThrowIfCancellationRequested();

        var scope = context.Scope;
        if (!string.Equals(scope.Kind, "subscription", StringComparison.Ordinal)
            || !scope.Id.StartsWith(SubscriptionPrefix, StringComparison.Ordinal)
            || !GuidText.TryNormalize(scope.Id[SubscriptionPrefix.Length..], out var subscriptionId))
        {
            throw new ArgumentException("The scope is not the scope of a subscription.", nameof(context));
        }

        // The two queries are independent: when one cannot be read, it is skipped under its own resource type and the other is still probed.
        var resources = new List<TlsHostRecord>();
        foreach (var source in new[] { TlsHostSource.Sites, TlsHostSource.FrontDoorEndpoints })
        {
            var resourceType = ResourceTypeOf(source);
            var discovery = await MappedCall.RunAsync(() => _discover(context, subscriptionId, source, cancellationToken), ownCall: true, cancellationToken).ConfigureAwait(false);
            if (discovery.Failure is { } failure)
            {
                context.Report(Skipped(scope.Id, resourceType, failure.Reason, failure.Code));
                continue;
            }

            if (discovery.Value!.DroppedRows > 0)
            {
                AzureLog.RowsDropped(context.Logger, discovery.Value.DroppedRows);
            }

            if (discovery.Value.Truncated)
            {
                context.Report(Skipped(scope.Id, resourceType, SkipReason.Error, "ResultTruncated"));
            }

            resources.AddRange(discovery.Value.Resources);
        }

        // One entry for each host, the first resource (in the order of the IDs) that serves it winning, and the hosts in a fixed order, so that the report does not depend on the order of the rows.
        var hosts = new SortedDictionary<string, TlsHostRecord>(StringComparer.Ordinal);
        var dropped = 0;
        foreach (var resource in resources.OrderBy(resource => resource.Id, StringComparer.OrdinalIgnoreCase).ThenBy(resource => resource.Id, StringComparer.Ordinal))
        {
            dropped += resource.Dropped;
            foreach (var host in resource.Hosts)
            {
                hosts.TryAdd(host, resource);
            }
        }

        // The hosts that come first in the order of the names are probed, whatever the order of the rows.
        var tooMany = hosts.Count > MaxHostsPerScope;
        var selected = hosts.Take(MaxHostsPerScope).ToArray();

        AzureLog.TlsHostsDiscovered(context.Logger, hosts.Count, dropped);

        var probes = new (TlsProbeResult PostQuantumOnly, TlsProbeResult? PostQuantumFirst)[selected.Length];
        await Parallel.ForEachAsync(
            Enumerable.Range(0, selected.Length),
            new ParallelOptions { MaxDegreeOfParallelism = MaxConcurrentHosts, CancellationToken = cancellationToken },
            async (position, token) => probes[position] = await ProbeHostAsync(selected[position].Key, token).ConfigureAwait(false)).ConfigureAwait(false);

        if (tooMany)
        {
            context.Report(Skipped(scope.Id, TlsKeyExchangeAssets.ResourceType, SkipReason.Unsupported, "TooManyHosts"));
        }

        var index = 0;
        foreach (var (host, source) in selected)
        {
            var (only, first) = probes[index++];
            var outcome = TlsKeyExchangeAssets.Create(_providerName, source, host, scope.Id, scope.AccountId, only, first);
            if (outcome.Asset is { } asset)
            {
                context.Report(asset);
                context.ResourceExamined();
            }
            else
            {
                AzureLog.TlsHostSkipped(context.Logger, host, outcome.Reason, outcome.ErrorCode!);
                context.Report(Skipped("tls://" + host + ":" + TlsConnector.Port, TlsKeyExchangeAssets.ResourceType, outcome.Reason, outcome.ErrorCode!));
            }
        }
    }

    // Two connections, one after the other. A host that gave no answer to the first (it did not resolve, refused, or timed out) is not asked again.
    private async ValueTask<(TlsProbeResult PostQuantumOnly, TlsProbeResult? PostQuantumFirst)> ProbeHostAsync(string host, CancellationToken cancellationToken)
    {
        var only = await _probe(host, TlsOffer.PostQuantumOnly, cancellationToken).ConfigureAwait(false);
        if (only.IsConnectionFailure)
        {
            return (only, null);
        }

        return (only, await _probe(host, TlsOffer.PostQuantumFirst, cancellationToken).ConfigureAwait(false));
    }

    private static string ResourceTypeOf(TlsHostSource source) => source == TlsHostSource.Sites ? "Microsoft.Web/sites" : "Microsoft.Cdn/profiles/afdendpoints";

    private SkippedResource Skipped(string resourceId, string resourceType, SkipReason reason, string errorCode) => new()
    {
        ProviderName = _providerName,
        ResourceId = resourceId,
        ResourceType = resourceType,
        Reason = reason,
        ErrorCode = errorCode,
    };
}

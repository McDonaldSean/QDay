// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Runtime.CompilerServices;

using Azure.ResourceManager.Resources;

using Microsoft.Extensions.Logging;

using QDay.Azure.Internal;
using QDay.Core.Model;
using QDay.Core.Scanning;

namespace QDay.Azure;

/// <summary>
/// The Azure provider of the scan engine. It turns the targets of <see cref="AzureScanOptions.Targets"/> into scopes (subscriptions and Key Vaults) and owns the analyzers that
/// read the certificates and the keys of a scope, the TLS listener certificates and the TLS policies of the HTTPS listeners of the Application Gateways of a subscription, and, only when <see cref="AzureScanOptions.ProbeTls"/> is on, the TLS key exchange of the sites and Front Door endpoints of a subscription. Register it with <c>AddAzure</c> on a <c>QDayBuilder</c>, or pass an instance to a <see cref="ScanEngine"/>.
/// </summary>
/// <remarks>
/// <para>
/// The provider only reads from Azure. It builds its own clients, so that every request goes through the read-only guard, and it never accepts a client from the caller.
/// Its settings are copied when it is created, so changing the <see cref="AzureScanOptions"/> object afterwards has no effect. Creating it sends no request.
/// </para>
/// <para>
/// One provider is used for many runs, also at the same time: everything that belongs to one run (the tenant lookup, the subscriptions that were resolved, the Key Vaults and Application Gateways that
/// Resource Graph listed) is kept in the <see cref="ScanRunState"/> of the run and never in the provider, so one run cannot see, or be spoilt by, another.
/// </para>
/// <para>
/// A target that cannot be resolved is reported to the <see cref="ScopeResolutionContext"/> as an unresolved target with a reason and a short error code, never with the text of a
/// service message. A caller that cancels gets an <see cref="OperationCanceledException"/> and nothing is reported for the request that was in flight. A request that the
/// read-only guard refused, and a token request for another service than the one a client belongs to, throw a <see cref="ReadOnlyGuardException"/>, which stops the scan.
/// </para>
/// </remarks>
public sealed class AzureScanProvider : ScanProvider
{
    private const string ProviderId = "azure";
    private const string SubscriptionKind = "subscription";
    private const string VaultKind = "vault";
    private const string SubscriptionPrefix = "/subscriptions/";
    private const string ManagementGroupPrefix = "/providers/Microsoft.Management/managementGroups/";

    private readonly AzureSettings _settings;
    private readonly AzureClientFactory _clients;
    private readonly object _cacheKey = new();
    private readonly CryptoAnalyzer[] _analyzers;
    private readonly PermissionRequirement[] _providerPermissions;

    /// <summary>Initializes a new instance of the <see cref="AzureScanProvider"/> class. It checks the options and sends no request.</summary>
    /// <param name="options">The options. They are copied.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">The options are not valid.</exception>
    /// <exception cref="InvalidOperationException">The <see cref="AzureScanOptions.ConfigureClientOptions"/> callback left a client option in a state that is not allowed.</exception>
    public AzureScanProvider(AzureScanOptions options)
    {
        _settings = AzureSettings.Create(options);
        _clients = new AzureClientFactory(_settings);

        _providerPermissions =
        [
            new PermissionRequirement
            {
                ProviderId = ProviderId,
                Action = "Microsoft.Resources/subscriptions/read",
                Plane = PermissionPlane.Management,
                Scope = "each subscription in scope",
                SuggestedRole = "Reader",
            },
            new PermissionRequirement
            {
                ProviderId = ProviderId,
                Action = "Microsoft.Management/managementGroups/read",
                Plane = PermissionPlane.Management,
                Scope = "each management group named as a target",
                SuggestedRole = "Reader",
            },
        ];

        PermissionRequirement[] analyzerPermissions =
        [
            new PermissionRequirement
            {
                ProviderId = ProviderId,
                AnalyzerId = KeyVaultCertificateAnalyzer.Id,
                Action = "Microsoft.KeyVault/vaults/read",
                Plane = PermissionPlane.Management,
                Scope = "each subscription in scope",
                SuggestedRole = "Reader",
            },
            new PermissionRequirement
            {
                ProviderId = ProviderId,
                AnalyzerId = KeyVaultCertificateAnalyzer.Id,
                Action = "Microsoft.KeyVault/vaults/certificates/read",
                Plane = PermissionPlane.Data,
                Scope = "each Key Vault in scope",
                SuggestedRole = "Key Vault Reader",
                Alternative = "Vault access policy with the certificate permissions Get and List",
            },
        ];

        PermissionRequirement[] keyPermissions =
        [
            new PermissionRequirement
            {
                ProviderId = ProviderId,
                AnalyzerId = KeyVaultKeyAnalyzer.Id,
                Action = "Microsoft.KeyVault/vaults/read",
                Plane = PermissionPlane.Management,
                Scope = "each subscription in scope",
                SuggestedRole = "Reader",
            },
            new PermissionRequirement
            {
                ProviderId = ProviderId,
                AnalyzerId = KeyVaultKeyAnalyzer.Id,
                Action = "Microsoft.KeyVault/vaults/keys/read",
                Plane = PermissionPlane.Data,
                Scope = "each Key Vault in scope",
                SuggestedRole = "Key Vault Reader",
                Alternative = "Vault access policy with the key permissions Get and List",
            },
        ];

        // The Application Gateway certificates are found with Resource Graph: nothing is sent to a gateway. A listener certificate that a gateway takes from a vault is read from that vault, with the
        // permission of the Key Vault certificate analyzer, and the vault may be outside the subscriptions in scope.
        PermissionRequirement[] gatewayPermissions =
        [
            new PermissionRequirement
            {
                ProviderId = ProviderId,
                AnalyzerId = ApplicationGatewayCertificateAnalyzer.Id,
                Action = "Microsoft.Network/applicationGateways/read",
                Plane = PermissionPlane.Management,
                Scope = "each subscription in scope",
                SuggestedRole = "Reader",
            },
            new PermissionRequirement
            {
                ProviderId = ProviderId,
                AnalyzerId = ApplicationGatewayCertificateAnalyzer.Id,
                Action = "Microsoft.KeyVault/vaults/certificates/read",
                Plane = PermissionPlane.Data,
                Scope = "each Key Vault that a listener certificate of an Application Gateway names, also outside the subscriptions in scope",
                SuggestedRole = "Key Vault Reader",
                Alternative = "Vault access policy with the certificate permissions Get and List",
            },
        ];

        // The TLS policy analyzer reads the same gateways from the same run cache, so it needs the one permission of the gateway query and sends nothing else.
        PermissionRequirement[] gatewayTlsPermissions =
        [
            new PermissionRequirement
            {
                ProviderId = ProviderId,
                AnalyzerId = ApplicationGatewayTlsAnalyzer.Id,
                Action = "Microsoft.Network/applicationGateways/read",
                Plane = PermissionPlane.Management,
                Scope = "each subscription in scope",
                SuggestedRole = "Reader",
            },
        ];

        // The key analyzer comes after the certificate analyzer. Both take the vaults of a run from the same run cache, so the vaults are listed once. The gateway analyzers come next: the certificates, then the TLS policies of the listeners, which use the same gateway rows.
        // The TLS probe analyzer exists only when the caller turned the probe on: with the option off nothing is queried and nothing is probed. Its Azure requests are two Resource Graph queries for host names;
        // the probe itself connects to those hosts on port 443 and is not an Azure request (see AzureScanOptions.ProbeTls).
        List<CryptoAnalyzer> analyzers =
        [
            new KeyVaultCertificateAnalyzer(_clients, new KeyVaultCertificateReader(_clients), _cacheKey, analyzerPermissions),
            new KeyVaultKeyAnalyzer(_clients, new KeyVaultKeyReader(_clients), _cacheKey, keyPermissions),
            new ApplicationGatewayCertificateAnalyzer(_clients, _cacheKey, gatewayPermissions),
            new ApplicationGatewayTlsAnalyzer(_clients, _cacheKey, gatewayTlsPermissions),
        ];

        if (_settings.ProbeTls)
        {
            PermissionRequirement[] tlsPermissions =
            [
                new PermissionRequirement
                {
                    ProviderId = ProviderId,
                    AnalyzerId = TlsKeyExchangeAnalyzer.Id,
                    Action = "Microsoft.Web/sites/read",
                    Plane = PermissionPlane.Management,
                    Scope = "each subscription in scope",
                    SuggestedRole = "Reader",
                },
                new PermissionRequirement
                {
                    ProviderId = ProviderId,
                    AnalyzerId = TlsKeyExchangeAnalyzer.Id,
                    Action = "Microsoft.Cdn/profiles/afdendpoints/read",
                    Plane = PermissionPlane.Management,
                    Scope = "each subscription in scope",
                    SuggestedRole = "Reader",
                },
            ];

            analyzers.Add(new TlsKeyExchangeAnalyzer(_clients, _cacheKey, tlsPermissions));
        }

        _analyzers = [.. analyzers];
    }

    /// <summary>Gets the ID of the kind of cloud this provider scans, <c>azure</c>.</summary>
    public override string Id => ProviderId;

    /// <summary>Gets the name of the provider: <see cref="AzureScanOptions.ProviderName"/>. It is unique within one engine.</summary>
    public override string Name => _settings.ProviderName;

    /// <summary>Gets the analyzers of the provider: the one that reads the certificates of Key Vaults, then the one that reads their keys, then the one that reads the TLS listener certificates of Application Gateways, then the one that reads the TLS policies of their HTTPS listeners.</summary>
    public override IReadOnlyList<CryptoAnalyzer> Analyzers => _analyzers;

    /// <summary>
    /// Resolves the targets, in the order they were given, into scopes: a <c>subscription</c> scope for every subscription of <see cref="AzureScanTarget.AllSubscriptions"/>, of a
    /// <see cref="AzureScanTarget.Subscription(string)"/> and of a <see cref="AzureScanTarget.ManagementGroup(string)"/>, and a <c>vault</c> scope for a
    /// <see cref="AzureScanTarget.KeyVault(Uri)"/>, which needs no request. A scope that two targets give is yielded once, the first time. The subscription IDs of the scopes that were
    /// yielded are registered in the cache of the run when the enumeration ends, also when it ends with an exception.
    /// </summary>
    /// <param name="context">Where targets that could not be resolved are reported, and the state of the run.</param>
    /// <param name="cancellationToken">Cancels the resolution.</param>
    /// <returns>The scopes.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="context"/> is <see langword="null"/>.</exception>
    /// <exception cref="OperationCanceledException">The caller cancelled. When the caller had cancelled, this is also what it gets when the request in flight came back with a failure of
    /// the service, the network or the credential (or with an answer that could not be read): nothing is reported for that request. A caller that did not cancel never gets it for such a failure:
    /// the failure is reported as an unresolved target instead.</exception>
    /// <exception cref="ReadOnlyGuardException">A request or a token request was refused by the read-only guard, however the refusal was wrapped.</exception>
    /// <remarks>
    /// <para>
    /// A target whose request fails is reported to <paramref name="context"/> as an unresolved target (<c>all-subscriptions</c> with the ID <c>*</c>, <c>subscription</c>,
    /// <c>management-group</c>) with the reason and the short error code of the failure. When the list of subscriptions fails after it gave some, those are yielded and the
    /// target is reported as unresolved as well. When the rows of a management group are incomplete, the scopes of the rows are yielded and the target is also reported
    /// as unresolved (<see cref="SkipReason.Error"/>, <c>ResultTruncated</c>). An empty list of subscriptions is reported as <see cref="SkipReason.NotFound"/> with the code
    /// <c>NoSubscriptions</c>. An answer that cannot be read is reported with <c>UnreadableResponse</c>. A subscription whose ID is not a GUID is dropped and counted in the log.
    /// When a page of the subscription list cannot be read, the subscriptions of the pages read before it are kept and scanned, the subscriptions of that page and of later pages are not,
    /// and the target is reported as unresolved.
    /// </para>
    /// <para>
    /// The ID of the scope of a <see cref="AzureScanTarget.Subscription(string)"/> is built from the ID of the target and never from the answer. The display name of a
    /// subscription, and the tenant, are taken from the answer: a display name that is empty, longer than 2,048 characters or has a control character is left out.
    /// </para>
    /// </remarks>
    public override IAsyncEnumerable<ScanScope> ResolveScopesAsync(ScopeResolutionContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        return ResolveCoreAsync(context, cancellationToken);
    }

    /// <summary>
    /// Describes the permissions the provider needs, in this order: reading the subscriptions, reading the management groups that are named as targets, listing the Key Vaults
    /// of a subscription and reading the certificates of a Key Vault (the data plane, with the access-policy equivalent), which belong to the certificate analyzer, then, for the key analyzer, listing the Key Vaults again and reading the keys of a Key Vault, and, for the Application Gateway analyzer, reading the Application Gateways of a subscription and the certificates of the vaults that their listener certificates name, and, for the Application Gateway TLS analyzer, reading the Application Gateways again. It does no I/O.
    /// </summary>
    /// <returns>The permissions.</returns>
    public override IReadOnlyList<PermissionRequirement> DescribePermissions() => [.. _providerPermissions, .. base.DescribePermissions()];

    private async IAsyncEnumerable<ScanScope> ResolveCoreAsync(ScopeResolutionContext context, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var cache = AzureRunCache.GetFor(context.RunState, _cacheKey, _clients, context.Logger);
        var yielded = new HashSet<(string Kind, string Id)>();
        var subscriptionIds = new List<string>();
        var subscriptionCount = 0;

        try
        {
            foreach (var target in _settings.Targets)
            {
                // A loop over targets looks at the token before each request.
                cancellationToken.ThrowIfCancellationRequested();

                var resolution = await ResolveAsync(target, cache, context.Logger, cancellationToken).ConfigureAwait(false);

                if (resolution.Dropped > 0)
                {
                    // The list of subscriptions is Resource Manager's, the rows of a management group are Resource Graph's: the line names the service that sent them.
                    if (resolution.DroppedAreListEntries)
                    {
                        AzureLog.SubscriptionsDropped(context.Logger, resolution.Dropped);
                    }
                    else
                    {
                        AzureLog.RowsDropped(context.Logger, resolution.Dropped);
                    }
                }

                if (resolution.Unresolved is not null)
                {
                    context.Report(resolution.Unresolved);
                }

                foreach (var scope in resolution.Scopes)
                {
                    if (!yielded.Add((scope.Kind, scope.Id)))
                    {
                        continue;
                    }

                    if (string.Equals(scope.Kind, SubscriptionKind, StringComparison.Ordinal))
                    {
                        subscriptionIds.Add(scope.Id[SubscriptionPrefix.Length..]);
                        subscriptionCount++;
                    }

                    yield return scope;
                }
            }
        }
        finally
        {
            // Registered also when resolution ends with an exception (a cancellation, a refusal of the guard, a bug): what was yielded is in the run.
            cache.RegisterSubscriptions(subscriptionIds);
        }

        AzureLog.SubscriptionsResolved(context.Logger, subscriptionCount);
    }

    private Task<TargetResolution> ResolveAsync(AzureScanTarget target, AzureRunCache cache, ILogger logger, CancellationToken cancellationToken) => target.Kind switch
    {
        AzureScanTargetKind.AllSubscriptions => ResolveAllSubscriptionsAsync(logger, cancellationToken),
        AzureScanTargetKind.Subscription => ResolveSubscriptionAsync(target.Id!, cancellationToken),
        AzureScanTargetKind.ManagementGroup => ResolveManagementGroupAsync(target.Id!, cache, cancellationToken),
        AzureScanTargetKind.KeyVault => Task.FromResult(ResolveVault(target.Id!)),
        _ => throw new InvalidOperationException("The target is not one of the defined kinds."),
    };

    // A Key Vault target needs no request and cannot fail.
    private TargetResolution ResolveVault(string id)
    {
        var host = id["https://".Length..];
        var name = host[..host.IndexOf('.', StringComparison.Ordinal)];
        return new TargetResolution([new ScanScope { ProviderName = Name, Kind = VaultKind, Id = id, DisplayName = name }], null, 0);
    }

    private async Task<TargetResolution> ResolveAllSubscriptionsAsync(ILogger logger, CancellationToken cancellationToken)
    {
        // Whatever was read is kept in this list, so that a list that fails on its second page still gives the subscriptions of the first.
        var subscriptions = new List<SubscriptionResource>();
        CallFailure? failure = null;
        var seenLinks = new HashSet<string>(StringComparer.Ordinal);

        var pages = _clients.ArmClient.GetSubscriptions().GetAllAsync(cancellationToken).AsPages().GetAsyncEnumerator(cancellationToken);
        try
        {
            while (true)
            {
                // A transport that does not look at the token must not be asked for another page once the caller has cancelled.
                cancellationToken.ThrowIfCancellationRequested();

                // The call holds the SDK's MoveNextAsync and the read of the page, and nothing of QDay's logic (see MappedCall).
                var page = await MappedCall.RunAsync(() => NextPageAsync(pages, logger), ownCall: false, cancellationToken).ConfigureAwait(false);

                if (page.Failure is { } pageFailure)
                {
                    failure = pageFailure;
                    break;
                }

                if (page.Value is not { } current)
                {
                    break;
                }

                subscriptions.AddRange(current.Values);

                // A list whose pages link to each other for ever must not keep the provider for ever.
                if (!string.IsNullOrEmpty(current.ContinuationToken) && !seenLinks.Add(current.ContinuationToken))
                {
                    failure = new CallFailure(SkipReason.Error, "RepeatedPagingLink");
                    break;
                }
            }
        }
        finally
        {
            await pages.DisposeAsync().ConfigureAwait(false);
        }

        var scopes = new List<ScanScope>();
        var dropped = 0;
        foreach (var subscription in subscriptions)
        {
            var data = subscription.Data;
            if (!GuidText.TryNormalize(data.SubscriptionId, out var id))
            {
                dropped++;
                continue;
            }

            scopes.Add(SubscriptionScope(id, data));
        }

        UnresolvedTarget? unresolved = null;
        if (failure is { } failed)
        {
            unresolved = Unresolved("all-subscriptions", "*", failed.Reason, failed.Code);
        }
        else if (scopes.Count == 0)
        {
            // An empty list is "no subscriptions". A list that had entries that were all dropped is not: something came and could not be used, and the result says so.
            unresolved = subscriptions.Count == 0
                ? Unresolved("all-subscriptions", "*", SkipReason.NotFound, "NoSubscriptions")
                : Unresolved("all-subscriptions", "*", SkipReason.Error, "UnreadableResponse");
        }

        return new TargetResolution(scopes, unresolved, dropped, DroppedAreListEntries: true);
    }

    // The one SDK call of the list: it moves to the next page and reads it. A null entry in the list ({"value":[null]}) makes the SDK throw a NullReferenceException out of MoveNextAsync;
    // that is an answer that cannot be read, so it becomes an InvalidDataException, which the mapping knows (UnreadableResponse). It is handled here and not in the shared mapping, because
    // a NullReferenceException of QDay's own code must still surface. Any NullReferenceException out of this SDK-only call is taken as an unreadable answer, because it cannot be told apart
    // from the SDK failing on a null entry (a credential or a transport inside the call can throw one too); the log line names the type. The message is fixed text: nothing of the answer is in it.
    private static async Task<global::Azure.Page<SubscriptionResource>?> NextPageAsync(IAsyncEnumerator<global::Azure.Page<SubscriptionResource>> pages, ILogger logger)
    {
        try
        {
            return await pages.MoveNextAsync().ConfigureAwait(false) ? pages.Current : null;
        }
        catch (NullReferenceException exception)
        {
            AzureLog.SubscriptionListUnreadable(logger, exception.GetType().Name);
            throw new InvalidDataException("Resource Manager answered with data that could not be read.");
        }
    }

    private async Task<TargetResolution> ResolveSubscriptionAsync(string id, CancellationToken cancellationToken)
    {
        var answer = await MappedCall.RunAsync(
            async () => (await _clients.ArmClient.GetSubscriptions().GetAsync(id, cancellationToken).ConfigureAwait(false)).Value,
            ownCall: false,
            cancellationToken).ConfigureAwait(false);

        if (answer.Failure is { } failure)
        {
            return new TargetResolution([], Unresolved("subscription", id, failure.Reason, failure.Code), 0);
        }

        // The ID of the scope is the ID of the target, never what the answer says.
        return new TargetResolution([SubscriptionScope(id, answer.Value!.Data)], null, 0);
    }

    private async Task<TargetResolution> ResolveManagementGroupAsync(string id, AzureRunCache cache, CancellationToken cancellationToken)
    {
        // The query is QDay's own code around the SDK call (the Resource Graph client and the tenant lookup), so a bug in it is not taken for a bad answer.
        var answer = await MappedCall.RunAsync(
            () => cache.ResourceGraph.QueryManagementGroupAsync(ResourceGraphQueries.Subscriptions, id, cancellationToken),
            ownCall: true,
            cancellationToken).ConfigureAwait(false);

        if (answer.Failure is { } failure)
        {
            return new TargetResolution([], Unresolved("management-group", id, failure.Reason, failure.Code), 0);
        }

        var rows = answer.Value!;
        var parentId = ManagementGroupPrefix + id;
        var scopes = new List<ScanScope>();
        var dropped = 0;
        foreach (var row in rows.Rows)
        {
            if (!SubscriptionRecord.TryRead(row, out var record))
            {
                dropped++;
                continue;
            }

            scopes.Add(new ScanScope
            {
                ProviderName = Name,
                Kind = SubscriptionKind,
                Id = SubscriptionPrefix + record.SubscriptionId,
                DisplayName = record.DisplayName,
                AccountId = GuidText.TryNormalize(record.TenantId, out var tenantId) ? tenantId : null,
                ParentId = parentId,
            });
        }

        // Rows that Resource Graph did not return are unknown: the scopes of the rows that came are scanned, and the target is reported as incomplete.
        // Otherwise, when nothing was scanned the result says why: no row at all is the same as an empty list of subscriptions, and rows that were all dropped came and could not be used.
        UnresolvedTarget? unresolved = null;
        if (rows.Truncated)
        {
            unresolved = Unresolved("management-group", id, SkipReason.Error, "ResultTruncated");
        }
        else if (rows.Rows.Count == 0)
        {
            unresolved = Unresolved("management-group", id, SkipReason.NotFound, "NoSubscriptions");
        }
        else if (scopes.Count == 0)
        {
            unresolved = Unresolved("management-group", id, SkipReason.Error, "UnreadableResponse");
        }

        return new TargetResolution(scopes, unresolved, dropped, DroppedAreListEntries: false);
    }

    private ScanScope SubscriptionScope(string subscriptionId, SubscriptionData data) => new()
    {
        ProviderName = Name,
        Kind = SubscriptionKind,
        Id = SubscriptionPrefix + subscriptionId,
        DisplayName = GraphJson.CleanText(data.DisplayName),
        AccountId = data.TenantId is { } tenantId ? tenantId.ToString("D", CultureInfo.InvariantCulture) : null,
    };

    private UnresolvedTarget Unresolved(string kind, string id, SkipReason reason, string errorCode) => new()
    {
        ProviderName = Name,
        Kind = kind,
        Id = id,
        Reason = reason,
        ErrorCode = errorCode,
    };

    private sealed record TargetResolution(IReadOnlyList<ScanScope> Scopes, UnresolvedTarget? Unresolved, int Dropped, bool DroppedAreListEntries = false);
}

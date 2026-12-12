// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using QDay.Core.Model;
using QDay.Core.Scanning;

namespace QDay.Azure.Internal;

/// <summary>
/// The analyzer that the scan engine runs for the TLS listener certificates of the Application Gateways of a <c>subscription</c> scope. The gateways come from the run cache (one Resource
/// Graph query per batch of subscriptions, shared by the whole run, and sent only when this analyzer asks); a <c>vault</c> scope is not its business. Nothing is sent to a gateway or to
/// Microsoft.Network: the certificates are the public data that Resource Graph holds, which <see cref="ApplicationGatewayCertificateReader"/> turns into assets.
/// <para>
/// Cancellation follows the rule of <see cref="KeyVaultCertificateAnalyzer"/>: a caller that cancelled gets an <see cref="OperationCanceledException"/> for any failure of the discovery that
/// <see cref="AzureErrors"/> knows, a refusal of the read-only guard is thrown as it is (also when it is wrapped), an exception that is not mapped (a bug) is thrown as it is, and a failure
/// of the discovery that the caller did not cause is a skipped scope (<c>Microsoft.Network/applicationGateways</c>, with the reason and the code of the failure). When the query may have
/// returned fewer rows than there are, the scope is also reported as skipped (before the gateways) (<see cref="SkipReason.Error"/>, <c>ResultTruncated</c>) and the rows that came are read. A row without a usable
/// gateway ID is dropped and counted in the log (as with Key Vaults). The assets and the skipped entries are reported in the order of the gateway IDs, so that the report does not depend on
/// the order in which the service returned the rows. A gateway whose row was usable counts as examined, also when it has no listener certificate. Everything is reported only after all gateways have been read, so an analysis that throws (a cancellation, a bug)
/// reports nothing for the scope.
/// </para>
/// </summary>
internal sealed class ApplicationGatewayCertificateAnalyzer : CryptoAnalyzer
{
    /// <summary>The ID of the analyzer.</summary>
    public const string Id = "azure.applicationgateway.certificates";

    private const string SubscriptionPrefix = "/subscriptions/";

    private readonly string _providerName;
    private readonly Func<AnalyzerContext, string, CancellationToken, Task<ApplicationGatewayDiscovery>> _discover;
    private readonly AnalyzerDescriptor _descriptor;

    /// <summary>Initializes a new instance of the <see cref="ApplicationGatewayCertificateAnalyzer"/> class.</summary>
    /// <param name="clients">The guarded clients. Their settings give the provider name.</param>
    /// <param name="cacheKey">The key under which the provider keeps the run cache in the <see cref="ScanRunState"/>.</param>
    /// <param name="permissions">The permissions that the analyzer needs, for its descriptor.</param>
    public ApplicationGatewayCertificateAnalyzer(AzureClientFactory clients, object cacheKey, IReadOnlyList<PermissionRequirement> permissions)
        : this(ProviderNameOf(clients), DiscoveryFrom(clients, cacheKey), permissions)
    {
    }

    // For tests: the caller says where the gateways come from. Production code uses the other constructor, so that every request comes from the factory and goes through its read-only guard.
    internal ApplicationGatewayCertificateAnalyzer(
        string providerName,
        Func<AnalyzerContext, string, CancellationToken, Task<ApplicationGatewayDiscovery>> discover,
        IReadOnlyList<PermissionRequirement> permissions)
    {
        ArgumentNullException.ThrowIfNull(providerName);
        ArgumentNullException.ThrowIfNull(discover);
        ArgumentNullException.ThrowIfNull(permissions);

        _providerName = providerName;
        _discover = discover;
        _descriptor = new AnalyzerDescriptor
        {
            Id = Id,
            DisplayName = "Application Gateway certificates",
            ResourceTypes = [ApplicationGatewayCertificateReader.CertificateResourceType],
            ScopeKinds = ["subscription"],
            Permissions = permissions,
        };
    }

    private static string ProviderNameOf(AzureClientFactory clients)
    {
        ArgumentNullException.ThrowIfNull(clients);
        return clients.Settings.ProviderName;
    }

    private static Func<AnalyzerContext, string, CancellationToken, Task<ApplicationGatewayDiscovery>> DiscoveryFrom(AzureClientFactory clients, object cacheKey)
    {
        ArgumentNullException.ThrowIfNull(clients);
        ArgumentNullException.ThrowIfNull(cacheKey);

        return (context, subscriptionId, cancellationToken) => AzureRunCache.GetFor(context.RunState, cacheKey, clients, context.Logger).GetApplicationGatewaysAsync(subscriptionId, cancellationToken);
    }

    /// <inheritdoc/>
    public override AnalyzerDescriptor Descriptor => _descriptor;

    /// <inheritdoc/>
    /// <exception cref="ArgumentException">The scope is not a <c>subscription</c> scope that this provider made.</exception>
    /// <exception cref="OperationCanceledException">The caller cancelled while a request was in flight.</exception>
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

        // The call is the run cache, which is QDay's own code around an SDK call, so the narrow entry point of the mapping is used (ownCall: true).
        var discovery = await MappedCall.RunAsync(() => _discover(context, subscriptionId, cancellationToken), ownCall: true, cancellationToken).ConfigureAwait(false);
        if (discovery.Failure is { } failure)
        {
            // The gateways of the subscription could not be listed: the scope is reported as skipped, and there is nothing to read.
            context.Report(Skipped(scope.Id, ApplicationGatewayCertificateReader.GatewayResourceType, failure.Reason, failure.Code));
            return;
        }

        // The query orders the rows, but the report does not depend on it.
        var gateways = discovery.Value!.Gateways
            .OrderBy(gateway => gateway.Id, StringComparer.OrdinalIgnoreCase)
            .ThenBy(gateway => gateway.Id, StringComparer.Ordinal);

        // Nothing is reported to the context until every gateway has been read, so that an exception (a cancellation, a bug) reports nothing for the scope, as the Key Vault analyzer does.
        var results = new List<ApplicationGatewayReadResult>();
        foreach (var gateway in gateways)
        {
            cancellationToken.ThrowIfCancellationRequested();

            results.Add(ApplicationGatewayCertificateReader.Read(gateway, _providerName, scope.Id, scope.AccountId, context.Logger, cancellationToken));
        }

        if (discovery.Value!.Truncated)
        {
            context.Report(Skipped(scope.Id, ApplicationGatewayCertificateReader.GatewayResourceType, SkipReason.Error, "ResultTruncated"));
        }

        foreach (var result in results)
        {
            foreach (var asset in result.Assets)
            {
                context.Report(asset);
            }

            foreach (var skipped in result.Skipped)
            {
                context.Report(skipped);
            }

            context.ResourceExamined();
        }
    }

    private SkippedResource Skipped(string resourceId, string resourceType, SkipReason reason, string errorCode) => new()
    {
        ProviderName = _providerName,
        ResourceId = resourceId,
        ResourceType = resourceType,
        Reason = reason,
        ErrorCode = errorCode,
    };
}

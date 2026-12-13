// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using QDay.Core.Model;
using QDay.Core.Scanning;

namespace QDay.Azure.Internal;

/// <summary>
/// The analyzer that the scan engine runs for the TLS settings of the HTTPS listeners of the Application Gateways of a <c>subscription</c> scope. It takes the gateways from the same run cache as <see cref="ApplicationGatewayCertificateAnalyzer"/>, so
/// no second query is sent, and it sends nothing to a gateway. <see cref="ApplicationGatewayTlsReader"/> turns each HTTPS listener into an asset, or a skipped entry. The cancellation, failure and truncation rules are those of the certificate analyzer:
/// a failure of the discovery that the caller did not cause is a skipped scope, a result that may be incomplete is reported as <c>ResultTruncated</c>, and everything is reported only after all gateways were read. Each HTTPS listener that was read counts as examined.
/// </summary>
internal sealed class ApplicationGatewayTlsAnalyzer : CryptoAnalyzer
{
    /// <summary>The ID of the analyzer.</summary>
    public const string Id = "azure.applicationgateway.tls";

    private const string SubscriptionPrefix = "/subscriptions/";

    private readonly string _providerName;
    private readonly Func<AnalyzerContext, string, CancellationToken, Task<ApplicationGatewayDiscovery>> _discover;
    private readonly AnalyzerDescriptor _descriptor;

    /// <summary>Initializes a new instance of the <see cref="ApplicationGatewayTlsAnalyzer"/> class.</summary>
    /// <param name="clients">The guarded clients. Their settings give the provider name.</param>
    /// <param name="cacheKey">The key under which the provider keeps the run cache in the <see cref="ScanRunState"/>.</param>
    /// <param name="permissions">The permissions that the analyzer needs, for its descriptor.</param>
    public ApplicationGatewayTlsAnalyzer(AzureClientFactory clients, object cacheKey, IReadOnlyList<PermissionRequirement> permissions)
        : this(ProviderNameOf(clients), DiscoveryFrom(clients, cacheKey), permissions)
    {
    }

    // For tests: the caller says where the gateways come from. Production code uses the other constructor, so that every request comes from the factory and goes through its read-only guard.
    internal ApplicationGatewayTlsAnalyzer(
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
            DisplayName = "Application Gateway TLS policies",
            ResourceTypes = [ApplicationGatewayTlsReader.ListenerResourceType],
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

        var discovery = await MappedCall.RunAsync(() => _discover(context, subscriptionId, cancellationToken), ownCall: true, cancellationToken).ConfigureAwait(false);
        if (discovery.Failure is { } failure)
        {
            context.Report(Skipped(scope.Id, failure.Reason, failure.Code));
            return;
        }

        var gateways = discovery.Value!.Gateways
            .OrderBy(gateway => gateway.Id, StringComparer.OrdinalIgnoreCase)
            .ThenBy(gateway => gateway.Id, StringComparer.Ordinal);

        var results = new List<ApplicationGatewayReadResult>();
        foreach (var gateway in gateways)
        {
            cancellationToken.ThrowIfCancellationRequested();

            results.Add(ApplicationGatewayTlsReader.Read(gateway, _providerName, scope.Id, scope.AccountId, context.Logger));
        }

        if (discovery.Value!.Truncated)
        {
            context.Report(Skipped(scope.Id, SkipReason.Error, "ResultTruncated"));
        }

        foreach (var result in results)
        {
            foreach (var asset in result.Assets)
            {
                context.Report(asset);
                context.ResourceExamined();
            }

            foreach (var skipped in result.Skipped)
            {
                context.Report(skipped);
                context.ResourceExamined();
            }
        }
    }

    private SkippedResource Skipped(string resourceId, SkipReason reason, string errorCode) => new()
    {
        ProviderName = _providerName,
        ResourceId = resourceId,
        ResourceType = ApplicationGatewayTlsReader.ListenerResourceType,
        Reason = reason,
        ErrorCode = errorCode,
    };
}

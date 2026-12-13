// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

namespace QDay.Azure.Internal;

/// <summary>
/// The Resource Graph queries the scanner sends.
/// </summary>
internal static class ResourceGraphQueries
{
    /// <summary>Lists the Key Vaults with what the scanner needs to read them.</summary>
    public const string Vaults =
        "resources | where type =~ 'microsoft.keyvault/vaults' | project id, name, location, resourceGroup, subscriptionId, tenantId, vaultUri = tostring(properties.vaultUri), enableRbacAuthorization = tobool(properties.enableRbacAuthorization), publicNetworkAccess = tostring(properties.publicNetworkAccess), networkDefaultAction = tostring(properties.networkAcls.defaultAction) | order by id asc";

    /// <summary>Lists the Application Gateways with their TLS listener certificates (<c>sslCertificates</c>: name, public certificate data and, when it comes from Key Vault, the secret ID) and their TLS settings (the SKU tier, <c>sslPolicy</c>, <c>defaultPredefinedSslPolicy</c>, <c>sslProfiles</c> and <c>httpListeners</c>, whole). Nothing else of a gateway is asked for; the TLS settings are not secret.</summary>
    public const string ApplicationGateways =
        "resources | where type =~ 'microsoft.network/applicationgateways' | project id, location, subscriptionId, tenantId, sslCertificates = properties.sslCertificates, skuTier = tostring(properties.sku.tier), sslPolicy = properties.sslPolicy, defaultPredefinedSslPolicy = properties.defaultPredefinedSslPolicy, sslProfiles = properties.sslProfiles, httpListeners = properties.httpListeners | order by id asc";

    /// <summary>
    /// Lists the host names of App Service and Functions sites (<c>enabledHostNames</c> and <c>hostNames</c>) that a TLS probe may connect to. Nothing else of a site is asked for.
    /// It is sent only when the TLS probe is turned on.
    /// </summary>
    public const string TlsSiteHosts =
        "resources | where type =~ 'microsoft.web/sites' | project id, type, location, subscriptionId, tenantId, enabledHostNames = properties.enabledHostNames, hostNames = properties.hostNames | order by id asc";

    /// <summary>
    /// Lists the host names of Azure Front Door endpoints (<c>hostName</c>) that a TLS probe may connect to. Nothing else of an endpoint is asked for.
    /// It is sent only when the TLS probe is turned on.
    /// </summary>
    public const string TlsFrontDoorHosts =
        "resources | where type =~ 'microsoft.cdn/profiles/afdendpoints' | project id, type, location, subscriptionId, tenantId, hostName = tostring(properties.hostName) | order by id asc";

    /// <summary>Lists the subscriptions as resource containers, for example the ones under a management group.</summary>
    public const string Subscriptions =
        "resourcecontainers | where type =~ 'microsoft.resources/subscriptions' | project subscriptionId, name, tenantId, state = tostring(properties.state) | order by subscriptionId asc";
}

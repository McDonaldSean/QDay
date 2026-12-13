// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

namespace QDay.Azure.Internal;

/// <summary>
/// The three Resource Graph queries the scanner sends.
/// </summary>
internal static class ResourceGraphQueries
{
    /// <summary>Lists the Key Vaults with what the scanner needs to read them.</summary>
    public const string Vaults =
        "resources | where type =~ 'microsoft.keyvault/vaults' | project id, name, location, resourceGroup, subscriptionId, tenantId, vaultUri = tostring(properties.vaultUri), enableRbacAuthorization = tobool(properties.enableRbacAuthorization), publicNetworkAccess = tostring(properties.publicNetworkAccess), networkDefaultAction = tostring(properties.networkAcls.defaultAction) | order by id asc";

    /// <summary>Lists the Application Gateways with their TLS listener certificates (<c>sslCertificates</c>: name, public certificate data and, when it comes from Key Vault, the secret ID) and their TLS settings (the SKU tier, <c>sslPolicy</c>, <c>defaultPredefinedSslPolicy</c>, <c>sslProfiles</c> and <c>httpListeners</c>, whole). Nothing else of a gateway is asked for; the TLS settings are not secret.</summary>
    public const string ApplicationGateways =
        "resources | where type =~ 'microsoft.network/applicationgateways' | project id, location, subscriptionId, tenantId, sslCertificates = properties.sslCertificates, skuTier = tostring(properties.sku.tier), sslPolicy = properties.sslPolicy, defaultPredefinedSslPolicy = properties.defaultPredefinedSslPolicy, sslProfiles = properties.sslProfiles, httpListeners = properties.httpListeners | order by id asc";

    /// <summary>Lists the subscriptions as resource containers, for example the ones under a management group.</summary>
    public const string Subscriptions =
        "resourcecontainers | where type =~ 'microsoft.resources/subscriptions' | project subscriptionId, name, tenantId, state = tostring(properties.state) | order by subscriptionId asc";
}

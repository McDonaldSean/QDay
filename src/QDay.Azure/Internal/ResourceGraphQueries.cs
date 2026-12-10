// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Azure.Internal;

/// <summary>
/// The two Resource Graph queries the scanner sends. They are equal, character for character, to the query of the recorded fixtures
/// <c>graph-vaults-all</c> and <c>graph-subscriptions</c>; a test compares them. Change a query here and in the fixtures together.
/// </summary>
internal static class ResourceGraphQueries
{
    /// <summary>Lists the Key Vaults with what the scanner needs to read them.</summary>
    public const string Vaults =
        "resources | where type =~ 'microsoft.keyvault/vaults' | project id, name, location, resourceGroup, subscriptionId, tenantId, vaultUri = tostring(properties.vaultUri), enableRbacAuthorization = tobool(properties.enableRbacAuthorization), publicNetworkAccess = tostring(properties.publicNetworkAccess), networkDefaultAction = tostring(properties.networkAcls.defaultAction) | order by id asc";

    /// <summary>Lists the subscriptions as resource containers, for example the ones under a management group.</summary>
    public const string Subscriptions =
        "resourcecontainers | where type =~ 'microsoft.resources/subscriptions' | project subscriptionId, name, tenantId, state = tostring(properties.state) | order by subscriptionId asc";
}

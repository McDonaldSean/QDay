// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Identity;
using Azure.ResourceManager;

namespace QDay.Azure.Internal;

/// <summary>The endpoints of each <see cref="AzureCloud"/>: Resource Manager, sign-in authority and Key Vault host suffix.</summary>
internal static class AzureEndpoints
{
    /// <summary>Gets every defined cloud.</summary>
    public static IReadOnlyList<AzureCloud> Clouds { get; } = [AzureCloud.Public, AzureCloud.UsGovernment, AzureCloud.China];

    /// <summary>Returns whether <paramref name="cloud"/> is one of the defined values.</summary>
    /// <param name="cloud">The value to check.</param>
    /// <returns><see langword="true"/> when the value is defined.</returns>
    public static bool IsDefined(AzureCloud cloud) => cloud is AzureCloud.Public or AzureCloud.UsGovernment or AzureCloud.China;

    /// <summary>Returns the Resource Manager environment of the cloud.</summary>
    /// <param name="cloud">The cloud.</param>
    /// <returns>The environment.</returns>
    public static ArmEnvironment GetArmEnvironment(AzureCloud cloud) => cloud switch
    {
        AzureCloud.Public => ArmEnvironment.AzurePublicCloud,
        AzureCloud.UsGovernment => ArmEnvironment.AzureGovernment,
        AzureCloud.China => ArmEnvironment.AzureChina,
        _ => throw Undefined(cloud),
    };

    /// <summary>Returns the host of the Resource Manager endpoint, for example <c>management.azure.com</c>.</summary>
    /// <param name="cloud">The cloud.</param>
    /// <returns>The host name.</returns>
    public static string GetResourceManagerHost(AzureCloud cloud) => GetArmEnvironment(cloud).Endpoint.Host;

    /// <summary>Returns the sign-in authority host of the cloud.</summary>
    /// <param name="cloud">The cloud.</param>
    /// <returns>The authority host.</returns>
    public static Uri GetAuthorityHost(AzureCloud cloud) => cloud switch
    {
        AzureCloud.Public => AzureAuthorityHosts.AzurePublicCloud,
        AzureCloud.UsGovernment => AzureAuthorityHosts.AzureGovernment,
        AzureCloud.China => AzureAuthorityHosts.AzureChina,
        _ => throw Undefined(cloud),
    };

    /// <summary>Returns the host suffix of the cloud's Key Vaults, without a leading dot.</summary>
    /// <param name="cloud">The cloud.</param>
    /// <returns>The suffix, for example <c>vault.azure.net</c>.</returns>
    public static string GetVaultSuffix(AzureCloud cloud) => cloud switch
    {
        AzureCloud.Public => "vault.azure.net",
        AzureCloud.UsGovernment => "vault.usgovcloudapi.net",
        AzureCloud.China => "vault.azure.cn",
        _ => throw Undefined(cloud),
    };

    private static ArgumentOutOfRangeException Undefined(AzureCloud cloud) =>
        new(nameof(cloud), cloud, "The cloud is not one of the defined values.");
}

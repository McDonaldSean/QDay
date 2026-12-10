// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Identity;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

public class AzureEndpointsTests
{
    [Theory]
    [InlineData(AzureCloud.Public, "management.azure.com", "vault.azure.net")]
    [InlineData(AzureCloud.UsGovernment, "management.usgovcloudapi.net", "vault.usgovcloudapi.net")]
    [InlineData(AzureCloud.China, "management.chinacloudapi.cn", "vault.azure.cn")]
    public void Each_cloud_has_its_hosts(AzureCloud cloud, string resourceManagerHost, string vaultSuffix)
    {
        Assert.Equal(resourceManagerHost, AzureEndpoints.GetResourceManagerHost(cloud));
        Assert.Equal(vaultSuffix, AzureEndpoints.GetVaultSuffix(cloud));
        Assert.True(AzureEndpoints.IsDefined(cloud));
    }

    [Fact]
    public void Each_cloud_has_its_authority_host()
    {
        Assert.Equal(AzureAuthorityHosts.AzurePublicCloud, AzureEndpoints.GetAuthorityHost(AzureCloud.Public));
        Assert.Equal(AzureAuthorityHosts.AzureGovernment, AzureEndpoints.GetAuthorityHost(AzureCloud.UsGovernment));
        Assert.Equal(AzureAuthorityHosts.AzureChina, AzureEndpoints.GetAuthorityHost(AzureCloud.China));
    }

    [Fact]
    public void An_undefined_cloud_is_refused_everywhere()
    {
        var undefined = (AzureCloud)42;

        Assert.False(AzureEndpoints.IsDefined(undefined));
        Assert.Throws<ArgumentOutOfRangeException>(() => AzureEndpoints.GetArmEnvironment(undefined));
        Assert.Throws<ArgumentOutOfRangeException>(() => AzureEndpoints.GetResourceManagerHost(undefined));
        Assert.Throws<ArgumentOutOfRangeException>(() => AzureEndpoints.GetAuthorityHost(undefined));
        Assert.Throws<ArgumentOutOfRangeException>(() => AzureEndpoints.GetVaultSuffix(undefined));
    }

    [Fact]
    public void Clouds_lists_every_defined_value()
    {
        Assert.Equal(Enum.GetValues<AzureCloud>().Order(), AzureEndpoints.Clouds.Order());
    }
}

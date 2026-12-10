// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

public class VaultNamesTests
{
    [Theory]
    [InlineData("abc", true)]
    [InlineData("kv-qday-main", true)]
    [InlineData("a1b", true)]
    [InlineData("a-b", true)]
    [InlineData("abcdefghijklmnopqrstuvwx", true)]
    [InlineData("ab", false)]
    [InlineData("", false)]
    [InlineData("abcdefghijklmnopqrstuvwxy", false)]
    [InlineData("1abc", false)]
    [InlineData("-abc", false)]
    [InlineData("abc-", false)]
    [InlineData("ab--c", false)]
    [InlineData("Abc", false)]
    [InlineData("ab_c", false)]
    [InlineData("ab.c", false)]
    [InlineData("ab c", false)]
    [InlineData("abc\n", false)]
    [InlineData("ab\u00e9", false)]
    [InlineData("\u212Abc", false)]
    public void IsValidName_follows_the_naming_rules(string name, bool expected)
    {
        Assert.Equal(expected, VaultNames.IsValidName(name));
    }

    [Theory]
    [InlineData("kv-qday-main.vault.azure.net", AzureCloud.Public, "kv-qday-main")]
    [InlineData("kv-qday-main.vault.usgovcloudapi.net", AzureCloud.UsGovernment, "kv-qday-main")]
    [InlineData("kv-qday-main.vault.azure.cn", AzureCloud.China, "kv-qday-main")]
    public void TryGetName_accepts_one_label_and_the_suffix_of_the_cloud(string host, AzureCloud cloud, string expectedName)
    {
        Assert.True(VaultNames.TryGetName(host, cloud, out var name));
        Assert.Equal(expectedName, name);
        Assert.True(VaultNames.TryGetCloud(host, out var found));
        Assert.Equal(cloud, found);
    }

    [Theory]
    [InlineData("kv-qday-main.vault.usgovcloudapi.net", AzureCloud.Public)]
    [InlineData("kv-qday-main.vault.azure.net", AzureCloud.China)]
    [InlineData("kv-qday-main.vault.azure.net.", AzureCloud.Public)]
    [InlineData("kv-qday-main.vault.azure.net.evil.example", AzureCloud.Public)]
    [InlineData("KV-QDAY-MAIN.vault.azure.net", AzureCloud.Public)]
    [InlineData("kv-qday-main.VAULT.azure.net", AzureCloud.Public)]
    [InlineData("vault.azure.net", AzureCloud.Public)]
    [InlineData(".vault.azure.net", AzureCloud.Public)]
    [InlineData("a.b.vault.azure.net", AzureCloud.Public)]
    [InlineData("xn--kv-qday.vault.azure.net", AzureCloud.Public)]
    [InlineData("kv-qday-mainvault.azure.net", AzureCloud.Public)]
    [InlineData("", AzureCloud.Public)]
    public void TryGetName_refuses_everything_else(string host, AzureCloud cloud)
    {
        Assert.False(VaultNames.TryGetName(host, cloud, out var name));
        Assert.Empty(name);
        Assert.False(VaultNames.IsVaultHost(host, cloud));
    }

    [Fact]
    public void TryGetName_refuses_null()
    {
        Assert.False(VaultNames.IsVaultHost(null, AzureCloud.Public));
        Assert.False(VaultNames.TryGetCloud(null, out _));
    }

    [Fact]
    public void A_vault_uri_of_another_cloud_is_refused_when_the_cloud_is_given()
    {
        var uri = new Uri("https://kv-qday-main.vault.usgovcloudapi.net/");

        Assert.True(VaultNames.TryParseVaultUri(uri, AzureCloud.UsGovernment, out var host));
        Assert.Equal("kv-qday-main.vault.usgovcloudapi.net", host);
        Assert.False(VaultNames.TryParseVaultUri(uri, AzureCloud.Public, out var none));
        Assert.Empty(none);
    }
}

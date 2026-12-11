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
    [InlineData("kv-qday-main.vault.azure.net", TestEnvironments.Public, "kv-qday-main")]
    [InlineData("kv-qday-main.vault.usgovcloudapi.net", TestEnvironments.UsGovernment, "kv-qday-main")]
    [InlineData("kv-qday-main.vault.azure.cn", TestEnvironments.China, "kv-qday-main")]
    public void TryGetName_accepts_one_label_and_the_suffix_of_the_environment(string host, string environment, string expectedName)
    {
        Assert.True(VaultNames.TryGetName(host, TestEnvironments.Resolved(environment), out var name));
        Assert.Equal(expectedName, name);

        // Of the three built-in environments the host belongs to exactly one.
        foreach (var other in TestEnvironments.BuiltInNames)
        {
            Assert.Equal(other == environment, VaultNames.IsVaultHost(host, TestEnvironments.Resolved(other)));
        }
    }

    [Theory]
    [InlineData("kv-qday-main.vault.usgovcloudapi.net", TestEnvironments.Public)]
    [InlineData("kv-qday-main.vault.azure.net", TestEnvironments.China)]
    [InlineData("kv-qday-main.vault.azure.net.", TestEnvironments.Public)]
    [InlineData("kv-qday-main.vault.azure.net.evil.example", TestEnvironments.Public)]
    [InlineData("KV-QDAY-MAIN.vault.azure.net", TestEnvironments.Public)]
    [InlineData("kv-qday-main.VAULT.azure.net", TestEnvironments.Public)]
    [InlineData("vault.azure.net", TestEnvironments.Public)]
    [InlineData(".vault.azure.net", TestEnvironments.Public)]
    [InlineData("a.b.vault.azure.net", TestEnvironments.Public)]
    [InlineData("xn--kv-qday.vault.azure.net", TestEnvironments.Public)]
    [InlineData("kv-qday-mainvault.azure.net", TestEnvironments.Public)]
    [InlineData("", TestEnvironments.Public)]
    public void TryGetName_refuses_everything_else(string host, string environment)
    {
        var resolved = TestEnvironments.Resolved(environment);

        Assert.False(VaultNames.TryGetName(host, resolved, out var name));
        Assert.Empty(name);
        Assert.False(VaultNames.IsVaultHost(host, resolved));
    }

    [Fact]
    public void TryGetName_refuses_null()
    {
        Assert.False(VaultNames.IsVaultHost(null, ResolvedEnvironment.Public));
        foreach (var environment in TestEnvironments.BuiltInNames)
        {
            Assert.False(VaultNames.IsVaultHost(null, TestEnvironments.Resolved(environment)));
        }
    }

    [Fact]
    public void A_vault_uri_of_another_environment_is_refused_when_the_environment_is_given()
    {
        var uri = new Uri("https://kv-qday-main.vault.usgovcloudapi.net/");

        Assert.True(VaultNames.TryParseVaultUri(uri, ResolvedEnvironment.UsGovernment, out var host));
        Assert.Equal("kv-qday-main.vault.usgovcloudapi.net", host);
        Assert.False(VaultNames.TryParseVaultUri(uri, ResolvedEnvironment.Public, out var none));
        Assert.Empty(none);
    }
}

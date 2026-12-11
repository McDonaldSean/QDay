// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Azure.Tests;

public class AzureScanTargetTests
{
    [Fact]
    public void AllSubscriptions_has_no_id()
    {
        var target = AzureScanTarget.AllSubscriptions;

        Assert.Equal(AzureScanTargetKind.AllSubscriptions, target.Kind);
        Assert.Null(target.Id);
        Assert.Equal("all-subscriptions", target.ToString());
        Assert.Equal(AzureScanTarget.AllSubscriptions, target);
    }

    [Theory]
    [InlineData("11111111-1111-1111-1111-111111111111", "11111111-1111-1111-1111-111111111111")]
    [InlineData("00000000-0000-0000-0000-0000000000AB", "00000000-0000-0000-0000-0000000000ab")]
    [InlineData("00000000-0000-0000-0000-00000000dead", "00000000-0000-0000-0000-00000000dead")]
    public void Subscription_keeps_the_guid_in_lower_case(string given, string expected)
    {
        var target = AzureScanTarget.Subscription(given);

        Assert.Equal(AzureScanTargetKind.Subscription, target.Kind);
        Assert.Equal(expected, target.Id);
        Assert.Equal("subscription:" + expected, target.ToString());
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData(" 11111111-1111-1111-1111-111111111111")]
    [InlineData("11111111-1111-1111-1111-111111111111 ")]
    [InlineData("11111111-1111-1111-1111-111111111111\n")]
    [InlineData("{11111111-1111-1111-1111-111111111111}")]
    [InlineData("(11111111-1111-1111-1111-111111111111)")]
    [InlineData("11111111111111111111111111111111")]
    [InlineData("11111111-1111-1111-1111-11111111111")]
    [InlineData("11111111-1111-1111-1111-1111111111111")]
    [InlineData("11111111-1111-1111-1111-11111111111g")]
    [InlineData("/subscriptions/11111111-1111-1111-1111-111111111111")]
    [InlineData("my-subscription")]
    public void Subscription_refuses_what_is_not_a_guid_in_the_D_format(string? given)
    {
        var exception = Assert.Throws<ArgumentException>(() => AzureScanTarget.Subscription(given!));

        Assert.Equal("subscriptionId", exception.ParamName);
    }

    [Theory]
    [InlineData("a")]
    [InlineData("qday-does-not-exist")]
    [InlineData("22222222-2222-2222-2222-222222222222")]
    [InlineData("Mixed_Case(1).Group-2")]
    [InlineData("x.y")]
    public void ManagementGroup_keeps_the_text_as_given(string given)
    {
        var target = AzureScanTarget.ManagementGroup(given);

        Assert.Equal(AzureScanTargetKind.ManagementGroup, target.Kind);
        Assert.Equal(given, target.Id);
        Assert.Equal("management-group:" + given, target.ToString());
    }

    [Fact]
    public void ManagementGroup_accepts_90_characters_and_refuses_91()
    {
        Assert.Equal(90, AzureScanTarget.ManagementGroup(new string('a', 90)).Id!.Length);

        Assert.Throws<ArgumentException>(() => AzureScanTarget.ManagementGroup(new string('a', 91)));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("ends-with-period.")]
    [InlineData("has space")]
    [InlineData("has/slash")]
    [InlineData("has:colon")]
    [InlineData("has\u00e9accent")]
    [InlineData("tab\t")]
    [InlineData("new\nline")]
    [InlineData("star*")]
    public void ManagementGroup_refuses_other_text(string? given)
    {
        var exception = Assert.Throws<ArgumentException>(() => AzureScanTarget.ManagementGroup(given!));

        Assert.Equal("managementGroupId", exception.ParamName);
    }

    [Theory]
    [InlineData("https://kv-qday-main.vault.azure.net", "https://kv-qday-main.vault.azure.net")]
    [InlineData("https://kv-qday-main.vault.azure.net/", "https://kv-qday-main.vault.azure.net")]
    [InlineData("https://kv-qday-main.vault.azure.net:443/", "https://kv-qday-main.vault.azure.net")]
    [InlineData("HTTPS://KV-QDAY-MAIN.VAULT.AZURE.NET/", "https://kv-qday-main.vault.azure.net")]
    [InlineData("https://kv-qday-main.vault.usgovcloudapi.net/", "https://kv-qday-main.vault.usgovcloudapi.net")]
    [InlineData("https://kv-qday-main.vault.azure.cn/", "https://kv-qday-main.vault.azure.cn")]
    [InlineData("https://abc.vault.azure.net/", "https://abc.vault.azure.net")]
    [InlineData("https://a1-b2-c3.vault.azure.net/", "https://a1-b2-c3.vault.azure.net")]
    [InlineData("https://abcdefghijklmnopqrstuvwx.vault.azure.net/", "https://abcdefghijklmnopqrstuvwx.vault.azure.net")]
    public void KeyVault_keeps_https_and_the_lower_case_host(string uri, string expectedId)
    {
        var target = AzureScanTarget.KeyVault(new Uri(uri));

        Assert.Equal(AzureScanTargetKind.KeyVault, target.Kind);
        Assert.Equal(expectedId, target.Id);
        Assert.Equal("vault:" + expectedId, target.ToString());
    }

    [Fact]
    public void KeyVault_refuses_null()
    {
        Assert.Throws<ArgumentNullException>(() => AzureScanTarget.KeyVault(null!));
    }

    [Theory]
    [InlineData("http://kv-qday-main.vault.azure.net/")]
    [InlineData("https://kv-qday-main.vault.azure.net:8443/")]
    [InlineData("https://alice:s3cret@kv-qday-main.vault.azure.net/")]
    [InlineData("https://kv-qday-main.vault.azure.net/certificates")]
    [InlineData("https://kv-qday-main.vault.azure.net//")]
    [InlineData("https://kv-qday-main.vault.azure.net/?api-version=1")]
    [InlineData("https://kv-qday-main.vault.azure.net?")]
    [InlineData("https://kv-qday-main.vault.azure.net/#fragment")]
    [InlineData("https://kv-qday-main.vault.azure.net/#")]
    [InlineData("https://evil.example/")]
    [InlineData("https://kv-qday-main.vault.azure.net.evil.example/")]
    [InlineData("https://kv-qday-main.vault.azure.net./")]
    [InlineData("https://vault.azure.net/")]
    [InlineData("https://a.b.vault.azure.net/")]
    [InlineData("https://ab.vault.azure.net/")]
    [InlineData("https://abcdefghijklmnopqrstuvwxy.vault.azure.net/")]
    [InlineData("https://kv--x.vault.azure.net/")]
    [InlineData("https://-kv-x.vault.azure.net/")]
    [InlineData("https://kv-x-.vault.azure.net/")]
    [InlineData("https://1kv-x.vault.azure.net/")]
    [InlineData("https://xn--80ak6aa92e.vault.azure.net/")]
    [InlineData("https://\u212Av-qday-main.vault.azure.net/")]
    [InlineData("https://kv-qday-main.vault.windows.net/")]
    [InlineData("https://kv-qday-main.managedhsm.azure.net/")]
    [InlineData("https://management.azure.com/")]
    [InlineData("ftp://kv-qday-main.vault.azure.net/")]
    public void KeyVault_refuses_what_is_not_a_vault_uri(string uri)
    {
        var exception = Assert.Throws<ArgumentException>(() => AzureScanTarget.KeyVault(new Uri(uri)));

        Assert.Equal("vaultUri", exception.ParamName);
        Assert.IsNotType<ArgumentNullException>(exception);
        Assert.DoesNotContain("s3cret", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void KeyVault_refuses_a_relative_uri()
    {
        Assert.Throws<ArgumentException>(() => AzureScanTarget.KeyVault(new Uri("/certificates", UriKind.Relative)));
    }

    [Fact]
    public void Targets_are_equal_on_kind_and_id()
    {
        Assert.Equal(
            AzureScanTarget.Subscription("11111111-1111-1111-1111-111111111111"),
            AzureScanTarget.Subscription("11111111-1111-1111-1111-111111111111".ToUpperInvariant()));
        Assert.Equal(
            AzureScanTarget.KeyVault(new Uri("https://kv-qday-main.vault.azure.net")).GetHashCode(),
            AzureScanTarget.KeyVault(new Uri("https://KV-QDAY-MAIN.vault.azure.net:443/")).GetHashCode());
        Assert.Equal(AzureScanTarget.ManagementGroup("g"), AzureScanTarget.ManagementGroup("g"));
        Assert.NotEqual(AzureScanTarget.ManagementGroup("g"), AzureScanTarget.ManagementGroup("G"));
        Assert.NotEqual<AzureScanTarget>(AzureScanTarget.ManagementGroup("g"), AzureScanTarget.AllSubscriptions);
        Assert.NotEqual(
            AzureScanTarget.ManagementGroup("11111111-1111-1111-1111-111111111111"),
            AzureScanTarget.Subscription("11111111-1111-1111-1111-111111111111"));
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Azure.Tests;

/// <summary>
/// <c>AzureScanTarget.KeyVault</c> and <c>AzureKeyVault.FromUri</c> cannot know the DNS suffix of the environment, so they check the shape of the URI only. Whether the host
/// belongs to the configured environment is decided where the settings are known: see <see cref="EnvironmentSettingsTests"/> and <see cref="AzureKeyVaultScannerArgumentTests"/>.
/// </summary>
public class VaultUriShapeTests
{
    [Theory]
    [InlineData("https://kv-qday-main.vault.azure.net/", "kv-qday-main")]
    [InlineData("https://kv-qday-main.vault.usgovcloudapi.net/", "kv-qday-main")]
    [InlineData("https://kv-qday-main.vault.azure.cn", "kv-qday-main")]
    [InlineData("https://kv-qday-main.vault.contoso.example/", "kv-qday-main")]
    [InlineData("https://KV-QDAY-MAIN.Vault.Contoso.Example:443", "kv-qday-main")]
    [InlineData("https://abc.contoso.example/", "abc")]
    [InlineData("https://abc.x/", "abc")]
    [InlineData("https://a1-b2-c3.a.b.c.d.example/", "a1-b2-c3")]
    [InlineData("https://kv-qday-main.vault.windows.net/", "kv-qday-main")]
    [InlineData("https://evil.example/", "evil")]
    [InlineData("https://vault.azure.net/", "vault")]
    public void A_well_formed_uri_of_any_suffix_is_accepted_by_the_target_and_by_FromUri(string uri, string name)
    {
        var target = AzureScanTarget.KeyVault(new Uri(uri));
        var vault = AzureKeyVault.FromUri(new Uri(uri));

        Assert.Equal(AzureScanTargetKind.KeyVault, target.Kind);
        Assert.Equal("https://" + new Uri(uri).IdnHost, target.Id);
        Assert.Equal(name, vault.Name);
        Assert.Equal(new Uri("https://" + new Uri(uri).IdnHost + "/"), vault.VaultUri);
        Assert.Null(vault.ResourceId);
    }

    [Theory]
    [InlineData("http://kv-qday-main.vault.contoso.example/")]
    [InlineData("ftp://kv-qday-main.vault.contoso.example/")]
    [InlineData("https://kv-qday-main.vault.contoso.example:8443/")]
    [InlineData("https://alice:s3cret@kv-qday-main.vault.contoso.example/")]
    [InlineData("https://kv-qday-main.vault.contoso.example/certificates")]
    [InlineData("https://kv-qday-main.vault.contoso.example//")]
    [InlineData("https://kv-qday-main.vault.contoso.example/?api-version=1")]
    [InlineData("https://kv-qday-main.vault.contoso.example?")]
    [InlineData("https://kv-qday-main.vault.contoso.example/#fragment")]
    [InlineData("https://kv-qday-main.vault.contoso.example/#")]
    [InlineData("https://kv-qday-main/")]
    [InlineData("https://kv-qday-main./")]
    [InlineData("https://kv-qday-main.vault.contoso.example./")]
    [InlineData("https://ab.vault.contoso.example/")]
    [InlineData("https://abcdefghijklmnopqrstuvwxy.vault.contoso.example/")]
    [InlineData("https://1kv-x.vault.contoso.example/")]
    [InlineData("https://-kv-x.vault.contoso.example/")]
    [InlineData("https://kv-x-.vault.contoso.example/")]
    [InlineData("https://kv--x.vault.contoso.example/")]
    [InlineData("https://a.b.vault.contoso.example/")]
    [InlineData("https://kv-qday-main.vault_x.contoso.example/")]
    [InlineData("https://192.0.2.1/")]
    [InlineData("https://xn--80ak6aa92e.vault.contoso.example/")]
    [InlineData("https://\u212Av-qday-main.vault.contoso.example/")]
    [InlineData("https://kv-qday-main.vault.contoso.\u00e9xample/")]
    public void A_malformed_uri_is_refused_by_the_target_and_by_FromUri(string uri)
    {
        var target = Assert.Throws<ArgumentException>(() => AzureScanTarget.KeyVault(new Uri(uri)));
        var vault = Assert.Throws<ArgumentException>(() => AzureKeyVault.FromUri(new Uri(uri)));

        Assert.Equal("vaultUri", target.ParamName);
        Assert.Equal("vaultUri", vault.ParamName);
        Assert.DoesNotContain("s3cret", target.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("s3cret", vault.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_relative_uri_and_null_are_refused_by_FromUri()
    {
        Assert.Throws<ArgumentException>(() => AzureKeyVault.FromUri(new Uri("/certificates", UriKind.Relative)));
        Assert.Throws<ArgumentNullException>(() => AzureKeyVault.FromUri(null!));
    }

    [Fact]
    public void FromUri_refuses_a_uri_with_a_path_even_when_the_host_is_good()
    {
        Assert.Throws<ArgumentException>(() => AzureKeyVault.FromUri(new Uri("https://kv-qday-main.vault.azure.net/certificates/x")));
        Assert.Throws<ArgumentException>(() => AzureKeyVault.FromUri(new Uri("https://kv-qday-main.vault.contoso.example/x")));
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;

using Azure.ResourceManager;

using QDay.Azure.Internal;
using QDay.Core.Model;
using QDay.Core.Scanning;

namespace QDay.Azure.Tests;

/// <summary>Edge cases of the environment checks that a review found untested: near misses that must be accepted, and refusals that only one rule gives.</summary>
public class EnvironmentEdgeCaseTests
{
    private const string Tenant = "00000000-0000-0000-0000-000000000002";

    [Theory]
    [InlineData("evilmanagement.contoso.example")]
    [InlineData("xmanagement.contoso.example")]
    [InlineData("vault.xmanagement.contoso.example")]
    public void A_suffix_that_only_ends_with_the_text_of_the_resource_manager_host_is_accepted(string suffix)
    {
        var environment = ResolvedEnvironment.Create(TestEnvironments.Custom, suffix, "options");

        Assert.Equal(suffix, environment.VaultSuffix);
    }

    [Fact]
    public void An_upper_case_i_in_a_suffix_is_lower_cased_whatever_the_culture_of_the_machine()
    {
        var before = CultureInfo.CurrentCulture;
        var beforeUi = CultureInfo.CurrentUICulture;
        try
        {
            CultureInfo.CurrentCulture = new CultureInfo("tr-TR");
            CultureInfo.CurrentUICulture = new CultureInfo("tr-TR");

            var environment = ResolvedEnvironment.Create(TestEnvironments.Custom, "VAULT.INFRA.EXAMPLE", "options");

            Assert.Equal("vault.infra.example", environment.VaultSuffix);
            Assert.True(environment.IsVaultHost("kv-qday-main.vault.infra.example"));
        }
        finally
        {
            CultureInfo.CurrentCulture = before;
            CultureInfo.CurrentUICulture = beforeUi;
        }
    }

    [Theory]
    [InlineData("http://kv-qday-main.vault.contoso.example:443/")]
    [InlineData("ftp://kv-qday-main.vault.contoso.example:443/")]
    public void A_scheme_other_than_https_is_refused_even_on_port_443(string uri)
    {
        Assert.Throws<ArgumentException>(() => AzureScanTarget.KeyVault(new Uri(uri)));
        Assert.Throws<ArgumentException>(() => AzureKeyVault.FromUri(new Uri(uri)));
        Assert.False(VaultNames.TryParseVaultUriShape(new Uri(uri), out _));
    }

    [Fact]
    public void The_factory_refuses_a_vault_uri_of_another_suffix_by_itself()
    {
        using var harness = new AzureTestHarness();
        var factory = harness.CreateClients();

        var exception = Assert.Throws<ArgumentException>(() => factory.CreateCertificateClient(new Uri("https://kv-qday-custom-a.vault.contoso.example/")));

        Assert.Equal("vaultUri", exception.ParamName);
        Assert.Contains("configured environment", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("https://kv-qday-main.vault.azure.net")]
    [InlineData("https://evil.example")]
    [InlineData("https://kv-qday-custom-a.vault.contoso.example.evil.example")]
    public void The_analyzer_refuses_a_vault_scope_of_another_suffix_by_itself_under_the_custom_environment(string id)
    {
        using var harness = new AzureTestHarness();
        var provider = harness.CreateProvider(TestEnvironments.Custom, configureOptions: options => options.KeyVaultDnsSuffix = TestEnvironments.CustomSuffix);
        var context = new AnalyzerContext(new ScanScope { ProviderName = "azure", Kind = "vault", Id = id, AccountId = Tenant });

        var exception = Assert.Throws<ArgumentException>(() => provider.Analyzers[0].AnalyzeAsync(context, TestContext.Current.CancellationToken).GetAwaiter().GetResult());

        Assert.Equal("context", exception.ParamName);
        Assert.Empty(harness.Handler.Requests);
        Assert.Empty(harness.Credential.Requests);
    }

    [Theory]
    [InlineData("https://management.contoso.example/?")]
    [InlineData("https://management.contoso.example?")]
    [InlineData("https://management.contoso.example/#")]
    [InlineData("https://management.contoso.example#")]
    public void An_endpoint_with_an_empty_query_or_an_empty_fragment_is_refused(string endpoint)
    {
        var environment = new ArmEnvironment(new Uri(endpoint), "https://management.contoso.example");

        Assert.Throws<ArgumentException>(() => ResolvedEnvironment.Create(environment, "vault.contoso.example", "options"));
    }

    [Fact]
    public void The_message_of_a_bad_suffix_shows_the_suffix_when_it_is_short_and_plain_and_never_a_control_character()
    {
        var shown = Assert.Throws<ArgumentException>(() => ResolvedEnvironment.Create(TestEnvironments.Custom, "vault.contoso.example/", "options"));
        var control = Assert.Throws<ArgumentException>(() => ResolvedEnvironment.Create(TestEnvironments.Custom, "vault.contoso.example\nnext", "options"));
        var text64 = new string('a', 64);
        var text65 = new string('a', 65);
        var at64 = Assert.Throws<ArgumentException>(() => ResolvedEnvironment.Create(TestEnvironments.Custom, text64, "options"));
        var at65 = Assert.Throws<ArgumentException>(() => ResolvedEnvironment.Create(TestEnvironments.Custom, text65, "options"));

        Assert.Contains("\"vault.contoso.example/\"", shown.Message, StringComparison.Ordinal);
        Assert.DoesNotContain('\n', control.Message);
        Assert.DoesNotContain("vault.contoso.example", control.Message.Replace("KeyVaultDnsSuffix", string.Empty, StringComparison.Ordinal), StringComparison.Ordinal);
        Assert.Contains(text64, at64.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(text65, at65.Message, StringComparison.Ordinal);
    }
}

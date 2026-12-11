// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Identity;
using Azure.ResourceManager;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>What <c>AzureScanOptions.ArmEnvironment</c>, <c>KeyVaultDnsSuffix</c> and <c>Credential</c> must be together when the scanner or provider is created.</summary>
public class EnvironmentSettingsTests
{
    private static AzureScanOptions CustomOptions(string? suffix = TestEnvironments.CustomSuffix, bool withCredential = true) => new()
    {
        ArmEnvironment = TestEnvironments.Custom,
        KeyVaultDnsSuffix = suffix,
        Credential = withCredential ? new FakeCredential() : null,
    };

    [Fact]
    public void A_custom_environment_without_a_suffix_is_refused()
    {
        var exception = Assert.Throws<ArgumentException>(() => AzureSettings.Create(CustomOptions(suffix: null)));

        Assert.Equal("options", exception.ParamName);
        Assert.Contains("KeyVaultDnsSuffix", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_custom_environment_without_a_credential_is_refused_with_advice_to_pass_one()
    {
        var exception = Assert.Throws<ArgumentException>(() => AzureSettings.Create(CustomOptions(withCredential: false)));

        Assert.Equal("options", exception.ParamName);
        Assert.Contains("Credential", exception.Message, StringComparison.Ordinal);
        Assert.Contains("set up for the environment", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_custom_environment_with_a_suffix_and_a_credential_is_accepted()
    {
        var options = CustomOptions();

        var settings = AzureSettings.Create(options);

        Assert.Same(options.Credential, settings.Credential);
        Assert.Equal(TestEnvironments.Custom, settings.Environment.ArmEnvironment);
        Assert.Equal("management.contoso.example", settings.Environment.ResourceManagerHost);
        Assert.Equal("vault.contoso.example", settings.Environment.VaultSuffix);
    }

    [Fact]
    public void A_custom_environment_is_not_given_the_default_credential_of_the_public_cloud_even_with_a_tenant()
    {
        var options = CustomOptions(withCredential: false);
        options.TenantId = "22222222-2222-2222-2222-222222222222";

        Assert.Throws<ArgumentException>(() => AzureSettings.Create(options));
    }

    // The credential does not show what it was created with, so the options are looked at where they are built.
    [Theory]
    [InlineData(TestEnvironments.Public, "https://login.microsoftonline.com/")]
    [InlineData(TestEnvironments.UsGovernment, "https://login.microsoftonline.us/")]
    [InlineData(TestEnvironments.China, "https://login.chinacloudapi.cn/")]
    public void The_default_credential_signs_in_at_the_authority_of_its_environment_and_in_the_tenant_that_was_given(string environment, string authority)
    {
        const string Tenant = "00000000-0000-0000-0000-000000000002";

        var withTenant = AzureSettings.CreateDefaultCredentialOptions(TestEnvironments.Resolved(environment), Tenant, "options");
        var withoutTenant = AzureSettings.CreateDefaultCredentialOptions(TestEnvironments.Resolved(environment), null, "options");

        Assert.Equal(new Uri(authority), withTenant.AuthorityHost);
        Assert.Equal(Tenant, withTenant.TenantId);
        Assert.Equal(new Uri(authority), withoutTenant.AuthorityHost);
        Assert.Null(withoutTenant.TenantId);
    }

    [Fact]
    public void The_default_credential_is_not_built_for_an_environment_whose_authority_is_not_known()
    {
        var exception = Assert.Throws<ArgumentException>(() => AzureSettings.CreateDefaultCredentialOptions(TestEnvironments.CustomResolved, null, "options"));

        Assert.Equal("options", exception.ParamName);
    }

    [Theory]
    [InlineData(TestEnvironments.Public)]
    [InlineData(TestEnvironments.UsGovernment)]
    [InlineData(TestEnvironments.China)]
    public void A_built_in_environment_with_a_suffix_of_its_own_uses_that_suffix(string environment)
    {
        var settings = AzureSettings.Create(new AzureScanOptions { ArmEnvironment = TestEnvironments.Arm(environment), KeyVaultDnsSuffix = TestEnvironments.CustomSuffix });

        Assert.Equal(TestEnvironments.CustomSuffix, settings.Environment.VaultSuffix);
        Assert.Equal(TestEnvironments.Resolved(environment).ResourceManagerHost, settings.Environment.ResourceManagerHost);
        Assert.IsType<DefaultAzureCredential>(settings.Credential);
        Assert.Equal(TestEnvironments.Resolved(environment).AuthorityHost, settings.Environment.AuthorityHost);
    }

    [Theory]
    [InlineData(TestEnvironments.Public, "vault.azure.net")]
    [InlineData(TestEnvironments.UsGovernment, "vault.usgovcloudapi.net")]
    [InlineData(TestEnvironments.China, "vault.azure.cn")]
    public void A_built_in_environment_without_a_suffix_uses_its_own_suffix(string environment, string suffix)
    {
        var settings = AzureSettings.Create(new AzureScanOptions { ArmEnvironment = TestEnvironments.Arm(environment) });

        Assert.Equal(suffix, settings.Environment.VaultSuffix);
    }

    [Fact]
    public void An_environment_that_is_equal_to_a_built_in_one_by_the_sdk_equality_is_that_built_in_environment()
    {
        // The endpoint without a trailing slash and the host in upper case are the same Uri; the audience is compared as text.
        var same = new ArmEnvironment(new Uri("https://MANAGEMENT.azure.com"), "https://management.azure.com/");

        var settings = AzureSettings.Create(new AzureScanOptions { ArmEnvironment = same, TenantId = "22222222-2222-2222-2222-222222222222" });

        Assert.Equal("vault.azure.net", settings.Environment.VaultSuffix);
        Assert.IsType<DefaultAzureCredential>(settings.Credential);
    }

    [Fact]
    public void An_environment_with_the_same_endpoint_as_a_built_in_one_but_another_audience_is_not_known()
    {
        var other = new ArmEnvironment(new Uri("https://management.azure.com"), "https://management.azure.com");

        Assert.Throws<ArgumentException>(() => AzureSettings.Create(new AzureScanOptions { ArmEnvironment = other }));
    }

    [Fact]
    public void Germany_is_an_environment_that_qday_does_not_know()
    {
        Assert.Throws<ArgumentException>(() => AzureSettings.Create(new AzureScanOptions { ArmEnvironment = ArmEnvironment.AzureGermany, KeyVaultDnsSuffix = "vault.contoso.example" }));
        Assert.Throws<ArgumentException>(() => AzureSettings.Create(new AzureScanOptions { ArmEnvironment = ArmEnvironment.AzureGermany, Credential = new FakeCredential() }));

        var settings = AzureSettings.Create(new AzureScanOptions { ArmEnvironment = ArmEnvironment.AzureGermany, KeyVaultDnsSuffix = "vault.contoso.example", Credential = new FakeCredential() });

        Assert.Equal("management.microsoftazure.de", settings.Environment.ResourceManagerHost);
    }

    [Fact]
    public void An_environment_that_is_not_set_is_refused_with_an_argument_exception_and_nothing_else()
    {
        var exception = Assert.Throws<ArgumentException>(() => AzureSettings.Create(new AzureScanOptions { ArmEnvironment = default, Credential = new FakeCredential(), KeyVaultDnsSuffix = TestEnvironments.CustomSuffix }));

        Assert.Contains("ArmEnvironment", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("http://management.contoso.example")]
    [InlineData("https://management.contoso.example:8443")]
    [InlineData("https://management.contoso.example/tenants")]
    [InlineData("https://management.contoso.example/?x=1")]
    public void An_endpoint_that_breaks_a_rule_is_refused(string endpoint)
    {
        var options = CustomOptions();
        options.ArmEnvironment = new ArmEnvironment(new Uri(endpoint), "https://management.contoso.example");

        var exception = Assert.Throws<ArgumentException>(() => AzureSettings.Create(options));

        Assert.Contains("ArmEnvironment.Endpoint", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("https://management.contoso.example x")]
    [InlineData("https://management.contoso.example\t")]
    public void An_audience_with_white_space_inside_or_a_control_character_is_refused(string audience)
    {
        var options = CustomOptions();
        options.ArmEnvironment = new ArmEnvironment(new Uri("https://management.contoso.example"), audience);

        var exception = Assert.Throws<ArgumentException>(() => AzureSettings.Create(options));

        Assert.Contains("ArmEnvironment.Audience must hold only printable ASCII characters without white space.", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(TestEnvironments.CustomSuffix)]
    [InlineData("contoso.example")]
    [InlineData(null)]
    public void An_endpoint_whose_host_ends_with_a_dot_is_refused_when_the_scanner_or_provider_is_created(string? suffix)
    {
        var options = CustomOptions(suffix);
        options.ArmEnvironment = new ArmEnvironment(new Uri("https://management.contoso.example./"), "https://management.contoso.example");

        var scanner = Assert.Throws<ArgumentException>(() => new AzureKeyVaultScanner(options));
        var provider = Assert.Throws<ArgumentException>(() => new AzureScanProvider(options));

        Assert.All([scanner, provider], exception => Assert.Contains("ArmEnvironment.Endpoint must have a host that is a DNS name of two or more labels (a-z, 0-9 and -) without a trailing dot.", exception.Message, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("vault")]
    [InlineData("https://vault.contoso.example")]
    [InlineData("vault.contoso.example/")]
    [InlineData("vault.contoso.example:443")]
    [InlineData("*.vault.contoso.example")]
    [InlineData("vault.contoso.ex\u00e4mple")]
    [InlineData("-vault.contoso.example")]
    public void A_bad_suffix_is_refused_when_the_settings_are_created(string suffix)
    {
        var exception = Assert.Throws<ArgumentException>(() => AzureSettings.Create(CustomOptions(suffix)));

        Assert.Contains("KeyVaultDnsSuffix", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(".vault.contoso.example")]
    [InlineData("VAULT.CONTOSO.EXAMPLE")]
    [InlineData(".Vault.Contoso.Example")]
    public void A_leading_dot_and_upper_case_are_accepted_and_normalized(string suffix)
    {
        var settings = AzureSettings.Create(CustomOptions(suffix));

        Assert.Equal("vault.contoso.example", settings.Environment.VaultSuffix);
    }

    [Fact]
    public void A_suffix_that_is_the_resource_manager_host_or_lies_under_it_is_refused()
    {
        Assert.Throws<ArgumentException>(() => AzureSettings.Create(CustomOptions("management.contoso.example")));
        Assert.Throws<ArgumentException>(() => AzureSettings.Create(CustomOptions("vault.management.contoso.example")));
        Assert.Throws<ArgumentException>(() => AzureSettings.Create(new AzureScanOptions { KeyVaultDnsSuffix = "management.azure.com" }));
    }

    [Fact]
    public void A_resource_manager_host_that_is_a_vault_host_of_the_suffix_is_refused()
    {
        var options = new AzureScanOptions
        {
            ArmEnvironment = new ArmEnvironment(new Uri("https://management.vault.contoso.example"), "https://management.vault.contoso.example"),
            KeyVaultDnsSuffix = "vault.contoso.example",
            Credential = new FakeCredential(),
        };

        Assert.Throws<ArgumentException>(() => AzureSettings.Create(options));
    }

    [Fact]
    public void A_vault_target_of_another_suffix_is_refused_and_the_message_names_the_suffix()
    {
        var options = CustomOptions();
        options.Targets.Add(AzureScanTarget.KeyVault(new Uri("https://kv-qday-main.vault.azure.net/")));

        var exception = Assert.Throws<ArgumentException>(() => AzureSettings.Create(options));

        Assert.Equal("targets", exception.ParamName);
        Assert.Contains("vault.contoso.example", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_vault_target_of_the_suffix_of_the_environment_is_accepted()
    {
        var options = CustomOptions();
        var target = AzureScanTarget.KeyVault(new Uri("https://kv-qday-custom.vault.contoso.example/"));
        options.Targets.Add(target);

        Assert.Equal([target], AzureSettings.Create(options).Targets);
    }

    [Fact]
    public void A_vault_target_of_the_suffix_of_the_environment_is_accepted_after_normalizing_the_suffix()
    {
        var options = CustomOptions(".VAULT.contoso.example");
        var target = AzureScanTarget.KeyVault(new Uri("https://kv-qday-custom.vault.contoso.example/"));
        options.Targets.Add(target);

        Assert.Equal([target], AzureSettings.Create(options).Targets);
    }

    [Fact]
    public void Under_the_public_cloud_a_vault_target_under_the_custom_suffix_is_refused()
    {
        var options = new AzureScanOptions();
        options.Targets.Add(AzureScanTarget.KeyVault(new Uri("https://kv-qday-custom.vault.contoso.example/")));

        var exception = Assert.Throws<ArgumentException>(() => AzureSettings.Create(options));

        Assert.Contains("vault.azure.net", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_target_of_the_suffix_is_judged_by_the_suffix_that_is_set_and_not_by_the_one_of_the_built_in_environment()
    {
        var options = new AzureScanOptions { KeyVaultDnsSuffix = TestEnvironments.CustomSuffix, Credential = new FakeCredential() };
        options.Targets.Add(AzureScanTarget.KeyVault(new Uri("https://kv-qday-main.vault.azure.net/")));

        Assert.Throws<ArgumentException>(() => AzureSettings.Create(options));
    }

    [Fact]
    public void The_scanner_and_the_provider_refuse_a_wrong_environment_when_they_are_created()
    {
        var withoutSuffix = CustomOptions(suffix: null);
        var withoutCredential = CustomOptions(withCredential: false);

        Assert.Throws<ArgumentException>(() => new AzureKeyVaultScanner(withoutSuffix));
        Assert.Throws<ArgumentException>(() => new AzureScanProvider(withoutSuffix));
        Assert.Throws<ArgumentException>(() => new AzureKeyVaultScanner(withoutCredential));
        Assert.Throws<ArgumentException>(() => new AzureScanProvider(withoutCredential));
        Assert.Throws<ArgumentException>(() => new AzureKeyVaultScanner(new AzureScanOptions { ArmEnvironment = default }));
        Assert.Throws<ArgumentException>(() => new AzureScanProvider(new AzureScanOptions { ArmEnvironment = default }));
    }

    [Fact]
    public void The_scanner_and_the_provider_accept_the_custom_environment_and_send_nothing()
    {
        using var harness = new AzureTestHarness();

        _ = harness.CreateScanner(TestEnvironments.Custom, configureOptions: options => options.KeyVaultDnsSuffix = TestEnvironments.CustomSuffix);
        _ = harness.CreateProvider(TestEnvironments.Custom, configureOptions: options => options.KeyVaultDnsSuffix = TestEnvironments.CustomSuffix);

        Assert.Empty(harness.Handler.Requests);
        Assert.Empty(harness.Credential.Requests);
    }

    [Fact]
    public void The_options_start_without_a_suffix()
    {
        Assert.Null(new AzureScanOptions().KeyVaultDnsSuffix);
        Assert.Equal(ArmEnvironment.AzurePublicCloud, new AzureScanOptions().ArmEnvironment);
    }

    [Fact]
    public void The_suffix_and_the_environment_of_the_options_are_copied()
    {
        var options = CustomOptions();
        var settings = AzureSettings.Create(options);

        options.KeyVaultDnsSuffix = "vault.other.example";
        options.ArmEnvironment = ArmEnvironment.AzureChina;

        Assert.Equal("vault.contoso.example", settings.Environment.VaultSuffix);
        Assert.Equal(TestEnvironments.Custom, settings.Environment.ArmEnvironment);
    }
}

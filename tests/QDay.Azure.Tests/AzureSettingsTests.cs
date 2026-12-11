// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Core;
using Azure.Identity;
using Azure.ResourceManager;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

public class AzureSettingsTests
{
    private static readonly AzureScanTarget MainVault = AzureScanTarget.KeyVault(new Uri("https://kv-qday-main.vault.azure.net/"));

    [Fact]
    public void Null_options_are_refused()
    {
        Assert.Throws<ArgumentNullException>(() => AzureSettings.Create(null!));
    }

    [Fact]
    public void The_defaults_scan_everything_in_the_public_cloud_with_a_default_credential()
    {
        var settings = AzureSettings.Create(new AzureScanOptions());

        Assert.Equal("azure", settings.ProviderName);
        Assert.Equal(ArmEnvironment.AzurePublicCloud, settings.Environment.ArmEnvironment);
        Assert.IsType<DefaultAzureCredential>(settings.Credential);
        Assert.Null(settings.HttpClient);
        Assert.Null(settings.ConfigureClientOptions);
        Assert.Equal([AzureScanTarget.AllSubscriptions], settings.Targets);
        Assert.Equal(4, settings.MaxConcurrentVaults);
        Assert.Null(settings.ResourceGraphPageSize);
    }

    [Theory]
    [InlineData(TestEnvironments.Public)]
    [InlineData(TestEnvironments.UsGovernment)]
    [InlineData(TestEnvironments.China)]
    public void A_null_credential_becomes_a_default_credential_for_every_built_in_environment(string environment)
    {
        var settings = AzureSettings.Create(new AzureScanOptions { ArmEnvironment = TestEnvironments.Arm(environment), TenantId = "22222222-2222-2222-2222-222222222222" });

        Assert.IsType<DefaultAzureCredential>(settings.Credential);
        Assert.Equal(TestEnvironments.Arm(environment), settings.Environment.ArmEnvironment);
    }

    [Fact]
    public void A_credential_that_is_given_is_used_as_it_is_and_the_tenant_is_ignored()
    {
        var credential = new FakeCredential();

        var settings = AzureSettings.Create(new AzureScanOptions { Credential = credential, TenantId = "not even a tenant id" });

        Assert.Same(credential, settings.Credential);
    }

    [Fact]
    public void The_client_and_the_callback_are_kept()
    {
        using var client = new HttpClient();
        Action<AzureClientKind, ClientOptions> callback = static (_, _) => { };

        var settings = AzureSettings.Create(new AzureScanOptions { Credential = new FakeCredential(), HttpClient = client, ConfigureClientOptions = callback });

        Assert.Same(client, settings.HttpClient);
        Assert.Same(callback, settings.ConfigureClientOptions);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("\t\n")]
    public void An_empty_provider_name_is_refused(string? name)
    {
        var exception = Assert.Throws<ArgumentException>(() => AzureSettings.Create(new AzureScanOptions { ProviderName = name! }));

        Assert.Contains("ProviderName", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void An_environment_that_is_not_set_is_refused()
    {
        var exception = Assert.Throws<ArgumentException>(() => AzureSettings.Create(new AzureScanOptions { ArmEnvironment = default }));

        Assert.Contains("ArmEnvironment", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(int.MinValue)]
    public void Fewer_than_one_concurrent_vault_is_refused(int value)
    {
        var exception = Assert.Throws<ArgumentException>(() => AzureSettings.Create(new AzureScanOptions { MaxConcurrentVaults = value }));

        Assert.Contains("MaxConcurrentVaults", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void One_concurrent_vault_is_fine()
    {
        Assert.Equal(1, AzureSettings.Create(new AzureScanOptions { MaxConcurrentVaults = 1 }).MaxConcurrentVaults);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-3)]
    public void A_page_size_below_one_is_refused(int value)
    {
        var exception = Assert.Throws<ArgumentException>(() => AzureSettings.Create(new AzureScanOptions { ResourceGraphPageSize = value }));

        Assert.Contains("ResourceGraphPageSize", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_page_size_is_kept()
    {
        Assert.Equal(2, AzureSettings.Create(new AzureScanOptions { ResourceGraphPageSize = 2 }).ResourceGraphPageSize);
    }

    [Fact]
    public void A_null_target_is_refused()
    {
        var options = new AzureScanOptions();
        options.Targets.Add(AzureScanTarget.AllSubscriptions);
        options.Targets.Add(null!);

        var exception = Assert.Throws<ArgumentException>(() => AzureSettings.Create(options));

        Assert.Contains("null", exception.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(TestEnvironments.UsGovernment, "https://kv-qday-main.vault.azure.net/", "vault.usgovcloudapi.net")]
    [InlineData(TestEnvironments.China, "https://kv-qday-main.vault.azure.net/", "vault.azure.cn")]
    [InlineData(TestEnvironments.Public, "https://kv-qday-main.vault.usgovcloudapi.net/", "vault.azure.net")]
    [InlineData(TestEnvironments.China, "https://kv-qday-main.vault.usgovcloudapi.net/", "vault.azure.cn")]
    [InlineData(TestEnvironments.Public, "https://kv-qday-main.vault.azure.cn/", "vault.azure.net")]
    [InlineData(TestEnvironments.UsGovernment, "https://kv-qday-main.vault.azure.cn/", "vault.usgovcloudapi.net")]
    public void A_vault_target_of_another_environment_is_refused(string environment, string vaultUri, string suffix)
    {
        var options = new AzureScanOptions { ArmEnvironment = TestEnvironments.Arm(environment) };
        options.Targets.Add(AzureScanTarget.KeyVault(new Uri(vaultUri)));

        var exception = Assert.Throws<ArgumentException>(() => AzureSettings.Create(options));

        Assert.Contains(suffix, exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(TestEnvironments.Public, "https://kv-qday-main.vault.azure.net/")]
    [InlineData(TestEnvironments.UsGovernment, "https://kv-qday-main.vault.usgovcloudapi.net/")]
    [InlineData(TestEnvironments.China, "https://kv-qday-main.vault.azure.cn/")]
    public void A_vault_target_of_the_environment_is_accepted(string environment, string vaultUri)
    {
        var options = new AzureScanOptions { ArmEnvironment = TestEnvironments.Arm(environment) };
        options.Targets.Add(AzureScanTarget.KeyVault(new Uri(vaultUri)));

        Assert.Single(AzureSettings.Create(options).Targets);
    }

    [Fact]
    public void Duplicate_targets_collapse_and_the_first_occurrence_is_kept()
    {
        var options = new AzureScanOptions();
        var subscription = AzureScanTarget.Subscription("11111111-1111-1111-1111-111111111111");
        options.Targets.Add(MainVault);
        options.Targets.Add(subscription);
        options.Targets.Add(AzureScanTarget.KeyVault(new Uri("https://KV-QDAY-MAIN.vault.azure.net:443")));
        options.Targets.Add(AzureScanTarget.Subscription("11111111-1111-1111-1111-111111111111".ToUpperInvariant()));
        options.Targets.Add(AzureScanTarget.ManagementGroup("g"));
        options.Targets.Add(AzureScanTarget.AllSubscriptions);
        options.Targets.Add(AzureScanTarget.AllSubscriptions);

        var settings = AzureSettings.Create(options);

        Assert.Equal([MainVault, subscription, AzureScanTarget.ManagementGroup("g"), AzureScanTarget.AllSubscriptions], settings.Targets);
    }

    [Fact]
    public void The_options_are_copied()
    {
        var credential = new FakeCredential();
        var options = new AzureScanOptions
        {
            ProviderName = "first",
            ArmEnvironment = ArmEnvironment.AzurePublicCloud,
            Credential = credential,
            MaxConcurrentVaults = 3,
            ResourceGraphPageSize = 2,
        };
        options.Targets.Add(MainVault);

        var settings = AzureSettings.Create(options);

        options.ProviderName = "second";
        options.ArmEnvironment = ArmEnvironment.AzureChina;
        options.Credential = new FakeCredential();
        options.HttpClient = new HttpClient();
        options.ConfigureClientOptions = static (_, _) => { };
        options.MaxConcurrentVaults = 9;
        options.ResourceGraphPageSize = 7;
        options.Targets.Clear();
        options.Targets.Add(AzureScanTarget.AllSubscriptions);
        options.Targets.Add(AzureScanTarget.ManagementGroup("g"));

        Assert.Equal("first", settings.ProviderName);
        Assert.Equal(ArmEnvironment.AzurePublicCloud, settings.Environment.ArmEnvironment);
        Assert.Same(credential, settings.Credential);
        Assert.Null(settings.HttpClient);
        Assert.Null(settings.ConfigureClientOptions);
        Assert.Equal(3, settings.MaxConcurrentVaults);
        Assert.Equal(2, settings.ResourceGraphPageSize);
        Assert.Equal([MainVault], settings.Targets);
        options.HttpClient.Dispose();
    }

    [Fact]
    public void The_targets_cannot_be_changed_through_the_settings()
    {
        var settings = AzureSettings.Create(new AzureScanOptions { Credential = new FakeCredential() });

        Assert.False(settings.Targets is IList<AzureScanTarget> { IsReadOnly: false });
    }

    [Fact]
    public void Creating_the_settings_does_no_io()
    {
        using var harness = new AzureTestHarness();
        var options = harness.CreateOptions();
        options.Credential = null;

        _ = AzureSettings.Create(options);
        _ = AzureSettings.Create(harness.CreateOptions());

        Assert.Empty(harness.Handler.Requests);
        Assert.Empty(harness.Credential.Requests);
    }

    [Fact]
    public void The_options_start_with_the_documented_defaults()
    {
        var options = new AzureScanOptions();

        Assert.Equal("azure", options.ProviderName);
        Assert.Equal(ArmEnvironment.AzurePublicCloud, options.ArmEnvironment);
        Assert.Null(options.KeyVaultDnsSuffix);
        Assert.Null(options.Credential);
        Assert.Null(options.TenantId);
        Assert.Null(options.HttpClient);
        Assert.Null(options.ConfigureClientOptions);
        Assert.Empty(options.Targets);
        Assert.Equal(4, options.MaxConcurrentVaults);
        Assert.Null(options.ResourceGraphPageSize);
    }
}

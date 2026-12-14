// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using Azure.Core;
using Azure.Identity;
using Azure.ResourceManager;

using QDay.Azure;

namespace QDay.Cli.Tests;

/// <summary>Reading and writing the process environment is not isolated, so the tests that do it never run at the same time as each other.</summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class ProcessEnvironmentGroup
{
    public const string Name = "ProcessEnvironment";
}

[Collection(ProcessEnvironmentGroup.Name)]
public class OptionMappingTests
{
    private const string SubscriptionA = "11111111-1111-1111-1111-111111111111";
    private const string SubscriptionB = "22222222-2222-2222-2222-222222222222";

    private static async Task<AzureScanOptions> OptionsOfAsync(TestEnvironment environment, params string[] args)
    {
        var exitCode = await environment.RunAsync(["scan", "--quiet", .. args]);
        Assert.True(exitCode == 0, environment.ErrorText);
        return Assert.IsType<AzureScanOptions>(environment.Options);
    }

    [Fact]
    public async Task Defaults_are_the_public_cloud_every_subscription_and_the_azure_cli_sign_in()
    {
        var environment = new TestEnvironment();

        var options = await OptionsOfAsync(environment);

        Assert.Equal(ArmEnvironment.AzurePublicCloud, options.ArmEnvironment);
        Assert.Null(options.KeyVaultDnsSuffix);
        Assert.Empty(options.Targets);
        Assert.Null(options.TenantId);
        Assert.IsType<AzureCliCredential>(options.Credential);
        Assert.Equal(1, environment.EnginesCreated);
    }

    [Fact]
    public async Task Subscriptions_management_groups_and_vaults_keep_the_order_given_with_subscriptions_first()
    {
        var environment = new TestEnvironment();

        var options = await OptionsOfAsync(
            environment,
            "--vault", "https://kv-qday-second.vault.azure.net",
            "--management-group", "group-b",
            "--subscription", SubscriptionB,
            "--vault", "https://kv-qday-first.vault.azure.net/",
            "--management-group", "group-a",
            "--subscription", SubscriptionA);

        Assert.Equal(
            [
                AzureScanTarget.Subscription(SubscriptionB),
                AzureScanTarget.Subscription(SubscriptionA),
                AzureScanTarget.ManagementGroup("group-b"),
                AzureScanTarget.ManagementGroup("group-a"),
                AzureScanTarget.KeyVault(new Uri("https://kv-qday-second.vault.azure.net")),
                AzureScanTarget.KeyVault(new Uri("https://kv-qday-first.vault.azure.net")),
            ],
            options.Targets);
    }

    [Theory]
    [InlineData("AzurePublicCloud", nameof(ArmEnvironment.AzurePublicCloud))]
    [InlineData("AzureGovernment", nameof(ArmEnvironment.AzureGovernment))]
    [InlineData("AzureChina", nameof(ArmEnvironment.AzureChina))]
    [InlineData("azuregovernment", nameof(ArmEnvironment.AzureGovernment))]
    public async Task Cloud_word_sets_the_environment_of_the_sdk(string word, string expectedName)
    {
        // The SDK's environment is a struct and cannot be theory data, so a row names it.
        var expected = expectedName switch
        {
            nameof(ArmEnvironment.AzureGovernment) => ArmEnvironment.AzureGovernment,
            nameof(ArmEnvironment.AzureChina) => ArmEnvironment.AzureChina,
            _ => ArmEnvironment.AzurePublicCloud,
        };
        var environment = new TestEnvironment();

        var options = await OptionsOfAsync(environment, "--cloud", word);

        Assert.Equal(expected, options.ArmEnvironment);

        // The tool has no option for another vault suffix: the built-in one of the environment is used.
        Assert.Null(options.KeyVaultDnsSuffix);
    }

    [Fact]
    public async Task Tenant_reaches_the_options()
    {
        var environment = new TestEnvironment();

        var options = await OptionsOfAsync(environment, "--tenant", "contoso.example");

        Assert.Equal("contoso.example", options.TenantId);
    }

    [Theory]
    [InlineData("azure-cli", typeof(AzureCliCredential))]
    [InlineData("AZURE-CLI", typeof(AzureCliCredential))]
    [InlineData("environment", typeof(EnvironmentCredential))]
    [InlineData("managed-identity", typeof(ManagedIdentityCredential))]
    public async Task Credential_word_gives_the_stated_credential(string word, Type expected)
    {
        var environment = new TestEnvironment();

        var options = await OptionsOfAsync(environment, "--credential", word);

        Assert.IsType(expected, options.Credential);
    }

    [Fact]
    public async Task Credential_default_leaves_the_credential_null_for_the_provider_to_create()
    {
        var environment = new TestEnvironment();

        var options = await OptionsOfAsync(environment, "--credential", "default");

        Assert.Null(options.Credential);
    }

    [Fact]
    public async Task The_word_workload_identity_gives_a_workload_identity_credential_through_the_command_line()
    {
        using var variables = new ProcessVariables(
            ("AZURE_CLIENT_ID", "00000000-0000-0000-0000-000000000001"),
            ("AZURE_TENANT_ID", "00000000-0000-0000-0000-000000000002"),
            ("AZURE_FEDERATED_TOKEN_FILE", Path.Combine(Path.GetTempPath(), "qday-test-token")));
        var environment = new TestEnvironment();

        var options = await OptionsOfAsync(environment, "--credential", "workload-identity");

        Assert.IsType<WorkloadIdentityCredential>(options.Credential);
    }

    [Fact]
    public async Task Credential_azure_cli_accepts_a_tenant()
    {
        var environment = new TestEnvironment();

        var options = await OptionsOfAsync(environment, "--credential", "azure-cli", "--tenant", "contoso.example");

        Assert.IsType<AzureCliCredential>(options.Credential);
        Assert.Equal("contoso.example", options.TenantId);
    }

    [Fact]
    public void Credential_workload_identity_gives_that_credential_with_the_tenant()
    {
        using var variables = new ProcessVariables(
            ("AZURE_CLIENT_ID", "00000000-0000-0000-0000-000000000001"),
            ("AZURE_TENANT_ID", "00000000-0000-0000-0000-000000000002"),
            ("AZURE_FEDERATED_TOKEN_FILE", Path.Combine(Path.GetTempPath(), "qday-test-token")));

        var options = AzureOptionsFactory.Create(new ScanSettings { Credential = CredentialChoice.WorkloadIdentity, Tenant = "00000000-0000-0000-0000-000000000003" }, _ => null);

        Assert.IsType<WorkloadIdentityCredential>(options.Credential);
        Assert.Equal("00000000-0000-0000-0000-000000000003", options.TenantId);
    }

    public static TheoryData<string> InvalidTenants => new()
    {
        "not a tenant!",
        "x y",
        "tenant_id",
        "tenant/id",
        "t\u00e9nant",
        "tenant\u202E",
        new string('a', 256),
        " ",
        string.Empty,
    };

    public static TheoryData<string> ValidTenants => new()
    {
        "00000000-0000-0000-0000-000000000003",
        "contoso.example",
        "a",
        "A-b.C-9",
        new string('a', 255),
    };

    [Theory]
    [MemberData(nameof(InvalidTenants))]
    public async Task A_tenant_that_is_neither_a_guid_nor_a_domain_name_is_an_invalid_command_line_with_the_message_of_the_tool(string tenant)
    {
        var environment = new TestEnvironment();

        var exitCode = await environment.RunAsync("scan", "--tenant", tenant);

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Equal(["--tenant must be a tenant ID (a GUID) or a domain name."], environment.ErrorLines);
        Assert.Equal(0, environment.EnginesCreated);
        Assert.Empty(environment.OutText);
    }

    [Theory]
    [MemberData(nameof(ValidTenants))]
    public async Task A_tenant_that_is_a_guid_or_a_domain_name_reaches_the_options(string tenant)
    {
        var environment = new TestEnvironment();

        var options = await OptionsOfAsync(environment, "--tenant", tenant);

        Assert.Equal(tenant, options.TenantId);
    }

    [Fact]
    public async Task The_message_for_a_tenant_does_not_name_a_library_or_a_parameter()
    {
        var environment = new TestEnvironment();

        await environment.RunAsync("scan", "--tenant", "x y");

        Assert.DoesNotContain("Parameter", environment.ErrorText, StringComparison.Ordinal);
        Assert.DoesNotContain("http", environment.ErrorText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_vault_uri_that_is_well_formed_but_not_under_the_suffix_of_the_cloud_is_refused_by_the_real_provider()
    {
        // The command line checks the shape of a vault URI only: which suffix the vaults of the cloud have is known to the provider, which is only constructed here and sends nothing.
        var environment = new TestEnvironment();
        environment.Use(e => e with
        {
            CreateEngine = (options, loggerFactory) =>
            {
                GC.KeepAlive(new AzureScanProvider(options));
                throw new InvalidOperationException("The provider accepted a vault outside the suffix of the cloud.");
            },
        });

        var exitCode = await environment.RunAsync("scan", "--quiet", "--vault", "https://example.com");

        Assert.Equal(ExitCodes.Failed, exitCode);
        var message = Assert.Single(environment.ErrorLines);
        Assert.Contains("https://example.com", message, StringComparison.Ordinal);
        Assert.Contains(".vault.azure.net", message, StringComparison.Ordinal);
        Assert.DoesNotContain("Unexpected error", message, StringComparison.Ordinal);
        Assert.DoesNotContain("Parameter", message, StringComparison.Ordinal);
        Assert.Empty(environment.OutText);
    }

    [Fact]
    public async Task The_message_of_the_real_provider_for_a_vault_of_another_cloud_is_printed_without_a_parameter_name()
    {
        // The real provider is only constructed, which sends nothing; if it accepted the vault, the function throws before an engine could run.
        var environment = new TestEnvironment();
        environment.Use(e => e with
        {
            CreateEngine = (options, loggerFactory) =>
            {
                GC.KeepAlive(new AzureScanProvider(options));
                throw new InvalidOperationException("The provider accepted a vault of another cloud.");
            },
        });

        var exitCode = await environment.RunAsync("scan", "--quiet", "--cloud", "AzureGovernment", "--vault", "https://kv-qday-main.vault.azure.net");

        Assert.Equal(ExitCodes.Failed, exitCode);
        var message = Assert.Single(environment.ErrorLines);
        Assert.DoesNotContain("Unexpected error", message, StringComparison.Ordinal);
        Assert.DoesNotContain("Parameter", message, StringComparison.Ordinal);
        Assert.Empty(environment.OutText);
    }

    [Fact]
    public async Task A_provider_that_refuses_its_options_is_invalid_settings_with_exit_code_3()
    {
        var environment = new TestEnvironment();
        environment.EngineFunctionThrows = new ArgumentException("The options are not valid.");

        var exitCode = await environment.RunAsync("scan");

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Equal(["The options are not valid."], environment.ErrorLines);
        Assert.DoesNotContain("Unexpected error", environment.ErrorText, StringComparison.Ordinal);
        Assert.Empty(environment.OutText);
    }

    [Fact]
    public async Task The_word_managed_identity_gives_a_managed_identity_credential_through_the_command_line()
    {
        // What the credential is given cannot be read back from it; CredentialPlanTests check that on the plan.
        var environment = new TestEnvironment();
        environment.SetVariable("AZURE_CLIENT_ID", "33333333-3333-3333-3333-333333333333");

        var options = await OptionsOfAsync(environment, "--credential", "managed-identity");

        Assert.IsType<ManagedIdentityCredential>(options.Credential);
    }

    [Theory]
    [InlineData(nameof(ArmEnvironment.AzurePublicCloud), "https://login.microsoftonline.com/")]
    [InlineData(nameof(ArmEnvironment.AzureGovernment), "https://login.microsoftonline.us/")]
    [InlineData(nameof(ArmEnvironment.AzureChina), "https://login.chinacloudapi.cn/")]
    public void Authority_host_is_the_one_of_the_cloud(string cloud, string expected)
    {
        // The SDK's environment is a struct and cannot be theory data, so a row names it.
        var environment = cloud switch
        {
            nameof(ArmEnvironment.AzureGovernment) => ArmEnvironment.AzureGovernment,
            nameof(ArmEnvironment.AzureChina) => ArmEnvironment.AzureChina,
            _ => ArmEnvironment.AzurePublicCloud,
        };

        Assert.Equal(new Uri(expected), AzureOptionsFactory.AuthorityHost(environment));
    }

    [Fact]
    public void An_invalid_target_is_an_argument_exception_from_the_factory()
    {
        var settings = new ScanSettings { Subscriptions = ["not-a-guid"] };

        Assert.Throws<ArgumentException>(() => AzureOptionsFactory.Create(settings, _ => null));
    }

    /// <summary>Sets process environment variables for a test and restores them afterwards.</summary>
    private sealed class ProcessVariables : IDisposable
    {
        private readonly (string Name, string? Value)[] _saved;

        public ProcessVariables(params (string Name, string? Value)[] values)
        {
            _saved = [.. values.Select(v => (v.Name, Environment.GetEnvironmentVariable(v.Name)))];
            foreach (var (name, value) in values)
            {
                Environment.SetEnvironmentVariable(name, value);
            }
        }

        public void Dispose()
        {
            foreach (var (name, value) in _saved)
            {
                Environment.SetEnvironmentVariable(name, value);
            }
        }
    }
}

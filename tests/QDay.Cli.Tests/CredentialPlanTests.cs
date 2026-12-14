// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using Azure.Identity;
using Azure.ResourceManager;

namespace QDay.Cli.Tests;

/// <summary>
/// The authority host, the tenant and the managed-identity client ID cannot be read back from a credential, so the choice is a pure method that returns a record,
/// and these tests check the record. The credential is then created from the record and from nothing else.
/// </summary>
public class CredentialPlanTests
{
    private const string Tenant = "00000000-0000-0000-0000-000000000003";
    private const string ClientId = "33333333-3333-3333-3333-333333333333";

    private static readonly Uri PublicHost = new("https://login.microsoftonline.com/");
    private static readonly Uri GovernmentHost = new("https://login.microsoftonline.us/");
    private static readonly Uri ChinaHost = new("https://login.chinacloudapi.cn/");

    // The SDK's environment is a struct and cannot be theory data, so the cases are the names of its fields.
    private static ArmEnvironment CloudOf(string name) => name switch
    {
        nameof(ArmEnvironment.AzureGovernment) => ArmEnvironment.AzureGovernment,
        nameof(ArmEnvironment.AzureChina) => ArmEnvironment.AzureChina,
        _ => ArmEnvironment.AzurePublicCloud,
    };

    private static Uri HostOf(string name) => name switch
    {
        nameof(ArmEnvironment.AzureGovernment) => GovernmentHost,
        nameof(ArmEnvironment.AzureChina) => ChinaHost,
        _ => PublicHost,
    };

    private static string? NoVariable(string name) => null;

    public static TheoryData<string> Clouds => new()
    {
        nameof(ArmEnvironment.AzurePublicCloud),
        nameof(ArmEnvironment.AzureGovernment),
        nameof(ArmEnvironment.AzureChina),
    };

    [Theory]
    [MemberData(nameof(Clouds))]
    public void Azure_cli_is_given_the_tenant_and_no_authority_host(string cloudName)
    {
        var cloud = CloudOf(cloudName);
        var without = AzureOptionsFactory.PlanCredential(new ScanSettings { Credential = CredentialChoice.AzureCli, Cloud = cloud }, NoVariable);
        var with = AzureOptionsFactory.PlanCredential(new ScanSettings { Credential = CredentialChoice.AzureCli, Cloud = cloud, Tenant = Tenant }, NoVariable);

        Assert.Equal(new CredentialPlan(CredentialChoice.AzureCli, null, null, null), without);
        Assert.Equal(new CredentialPlan(CredentialChoice.AzureCli, Tenant, null, null), with);
    }

    [Theory]
    [MemberData(nameof(Clouds))]
    public void Environment_is_given_the_authority_host_of_the_cloud_and_no_tenant(string cloudName)
    {
        var cloud = CloudOf(cloudName);
        var without = AzureOptionsFactory.PlanCredential(new ScanSettings { Credential = CredentialChoice.Environment, Cloud = cloud }, NoVariable);
        var with = AzureOptionsFactory.PlanCredential(new ScanSettings { Credential = CredentialChoice.Environment, Cloud = cloud, Tenant = Tenant }, NoVariable);

        Assert.Equal(new CredentialPlan(CredentialChoice.Environment, null, HostOf(cloudName), null), without);
        Assert.Equal(new CredentialPlan(CredentialChoice.Environment, null, HostOf(cloudName), null), with);
    }

    [Theory]
    [MemberData(nameof(Clouds))]
    public void Workload_identity_is_given_the_authority_host_of_the_cloud_and_the_tenant(string cloudName)
    {
        var cloud = CloudOf(cloudName);
        var without = AzureOptionsFactory.PlanCredential(new ScanSettings { Credential = CredentialChoice.WorkloadIdentity, Cloud = cloud }, NoVariable);
        var with = AzureOptionsFactory.PlanCredential(new ScanSettings { Credential = CredentialChoice.WorkloadIdentity, Cloud = cloud, Tenant = Tenant }, NoVariable);

        Assert.Equal(new CredentialPlan(CredentialChoice.WorkloadIdentity, null, HostOf(cloudName), null), without);
        Assert.Equal(new CredentialPlan(CredentialChoice.WorkloadIdentity, Tenant, HostOf(cloudName), null), with);
    }

    [Theory]
    [MemberData(nameof(Clouds))]
    public void Managed_identity_is_given_neither_a_tenant_nor_an_authority_host(string cloudName)
    {
        var cloud = CloudOf(cloudName);
        var plan = AzureOptionsFactory.PlanCredential(new ScanSettings { Credential = CredentialChoice.ManagedIdentity, Cloud = cloud, Tenant = Tenant }, NoVariable);

        Assert.Equal(new CredentialPlan(CredentialChoice.ManagedIdentity, null, null, null), plan);
    }

    [Theory]
    [MemberData(nameof(Clouds))]
    public void Default_is_given_nothing_because_the_provider_creates_the_credential(string cloudName)
    {
        var cloud = CloudOf(cloudName);
        var plan = AzureOptionsFactory.PlanCredential(new ScanSettings { Credential = CredentialChoice.Default, Cloud = cloud, Tenant = Tenant }, name => ClientId);

        Assert.Equal(new CredentialPlan(CredentialChoice.Default, null, null, null), plan);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("\t \r\n")]
    public void Managed_identity_is_the_system_assigned_one_when_the_client_id_is_not_set_empty_or_blank(string? value)
    {
        var plan = AzureOptionsFactory.PlanCredential(new ScanSettings { Credential = CredentialChoice.ManagedIdentity }, name => name == "AZURE_CLIENT_ID" ? value : "wrong variable");

        Assert.Null(plan.ManagedIdentityClientId);
    }

    [Fact]
    public void Managed_identity_is_the_user_assigned_one_when_a_client_id_is_set_and_it_is_read_from_AZURE_CLIENT_ID()
    {
        var asked = new List<string>();

        var plan = AzureOptionsFactory.PlanCredential(
            new ScanSettings { Credential = CredentialChoice.ManagedIdentity },
            name =>
            {
                asked.Add(name);
                return ClientId;
            });

        Assert.Equal(ClientId, plan.ManagedIdentityClientId);
        Assert.Equal(["AZURE_CLIENT_ID"], asked);
    }

    [Theory]
    [InlineData(nameof(CredentialChoice.AzureCli), typeof(AzureCliCredential))]
    [InlineData(nameof(CredentialChoice.Environment), typeof(EnvironmentCredential))]
    [InlineData(nameof(CredentialChoice.ManagedIdentity), typeof(ManagedIdentityCredential))]
    public void The_credential_is_created_from_the_plan(string kind, Type expected)
    {
        var credential = AzureOptionsFactory.CreateCredential(new CredentialPlan(Enum.Parse<CredentialChoice>(kind), null, null, null));

        Assert.IsType(expected, credential);
    }

    [Fact]
    public void A_user_assigned_managed_identity_credential_is_created_from_the_plan()
    {
        var credential = AzureOptionsFactory.CreateCredential(new CredentialPlan(CredentialChoice.ManagedIdentity, null, null, ClientId));

        Assert.IsType<ManagedIdentityCredential>(credential);
    }

    [Fact]
    public void No_credential_is_created_for_the_default_kind()
    {
        Assert.Null(AzureOptionsFactory.CreateCredential(new CredentialPlan(CredentialChoice.Default, null, null, null)));
    }

    [Fact]
    public void A_plan_with_an_authority_host_creates_the_credential()
    {
        // The credential keeps the authority host in its options and does not give it back: which host each cloud gives is checked on the plan above.
        var credential = AzureOptionsFactory.CreateCredential(new CredentialPlan(CredentialChoice.Environment, null, ChinaHost, null));

        Assert.IsType<EnvironmentCredential>(credential);
    }


    [Fact]
    public void A_client_id_with_white_space_around_it_is_trimmed()
    {
        var plan = AzureOptionsFactory.PlanCredential(new ScanSettings { Credential = CredentialChoice.ManagedIdentity }, name => " 00000000-0000-0000-0000-00000000000c \t");

        Assert.Equal("00000000-0000-0000-0000-00000000000c", plan.ManagedIdentityClientId);
    }

    [Fact]
    public void The_azure_cli_options_hold_the_tenant_of_the_plan()
    {
        var options = AzureOptionsFactory.CliOptions(new CredentialPlan(CredentialChoice.AzureCli, Tenant, null, null));

        Assert.Equal(Tenant, options.TenantId);
    }

    [Fact]
    public void The_azure_cli_options_have_no_tenant_when_the_plan_has_none()
    {
        var options = AzureOptionsFactory.CliOptions(new CredentialPlan(CredentialChoice.AzureCli, null, null, null));

        Assert.Null(options.TenantId);
    }

    [Theory]
    [MemberData(nameof(Clouds))]
    public void The_environment_options_hold_the_authority_host_of_the_plan(string cloudName)
    {
        var host = HostOf(cloudName);

        var options = AzureOptionsFactory.EnvironmentOptions(new CredentialPlan(CredentialChoice.Environment, null, host, null));

        Assert.Equal(host, options.AuthorityHost);
    }

    [Theory]
    [MemberData(nameof(Clouds))]
    public void The_workload_options_hold_the_authority_host_and_the_tenant_of_the_plan(string cloudName)
    {
        var host = HostOf(cloudName);

        var options = AzureOptionsFactory.WorkloadOptions(new CredentialPlan(CredentialChoice.WorkloadIdentity, Tenant, host, null));

        Assert.Equal(host, options.AuthorityHost);
        Assert.Equal(Tenant, options.TenantId);
    }

    [Fact]
    public void The_workload_options_have_no_tenant_when_the_plan_has_none()
    {
        var options = AzureOptionsFactory.WorkloadOptions(new CredentialPlan(CredentialChoice.WorkloadIdentity, null, ChinaHost, null));

        Assert.Null(options.TenantId);
    }

    // The only public member of a managed identity ID that shows what it holds is ToString: Equals is by reference and there is no property.
    [Fact]
    public void The_managed_identity_is_system_assigned_when_the_plan_has_no_client_id()
    {
        var identity = AzureOptionsFactory.ManagedIdentity(new CredentialPlan(CredentialChoice.ManagedIdentity, null, null, null));

        Assert.DoesNotContain(ClientId, identity.ToString(), StringComparison.Ordinal);
        Assert.NotEqual(ManagedIdentityId.FromUserAssignedClientId(ClientId).ToString(), identity.ToString());
    }

    [Fact]
    public void The_managed_identity_is_user_assigned_with_the_client_id_of_the_plan()
    {
        var identity = AzureOptionsFactory.ManagedIdentity(new CredentialPlan(CredentialChoice.ManagedIdentity, null, null, ClientId));

        Assert.Contains(ClientId, identity.ToString(), StringComparison.Ordinal);
    }
}

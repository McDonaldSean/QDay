// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using Azure.Core;
using Azure.ResourceManager;

using Microsoft.Extensions.Configuration;

using QDay.Azure;

namespace QDay.ScanJob.Tests;

public class ScanJobSettingsTests
{
    // Made-up IDs.
    private const string First = "11111111-1111-1111-1111-111111111111";
    private const string Second = "22222222-2222-2222-2222-222222222222";
    private const string IdentityId = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/example-rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/example-identity";
    private const string Storage = "UseDevelopmentStorage=true";

    // The path of the job: bind the options from the configuration, validate them, then parse them.
    private static ScanJobOptions Bind(params (string Key, string? Value)[] values)
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(values.Select(v => new KeyValuePair<string, string?>(v.Key, v.Value))).Build();
        var options = new ScanJobOptions();
        ScanJobOptions.Bind(options, configuration);
        return options;
    }

    // The storage is required, so a test that does not set one is given one.
    private static (string Key, string? Value)[] WithStorage((string Key, string? Value)[] values) =>
        values.Any(v => v.Key == "ConnectionStrings:blobs") ? values : [("ConnectionStrings:blobs", Storage), .. values];

    private static List<string> Failures(ScanJobOptions options) => new ScanJobOptionsValidator().Validate(null, options).Failures?.ToList() ?? [];

    private static ScanJobSettings Read(params (string Key, string? Value)[] values)
    {
        var options = Bind(WithStorage(values));
        Assert.Empty(Failures(options));
        return ScanJobSettings.From(options);
    }

    private static List<string> Invalid(params (string Key, string? Value)[] values) => Failures(Bind(WithStorage(values)));

    [Fact]
    public void Nothing_set_scans_every_subscription_with_the_defaults()
    {
        var settings = Read();

        Assert.Empty(settings.Targets);
        Assert.Null(settings.ManagedIdentityClientId);
        Assert.Equal("reports", settings.ContainerName);
        Assert.Equal(ArmEnvironment.AzurePublicCloud, settings.ArmEnvironment);
        Assert.Equal(["cbom", "sarif", "md", "html", "csv"], settings.Reports.Select(writer => writer.Format));
        Assert.Equal(Storage, settings.Storage);
    }

    [Fact]
    public void Subscriptions_can_be_one_comma_separated_value()
    {
        var settings = Read(("QDay:ScanJob:Subscriptions", $"{First}, {Second.ToUpperInvariant()}"));

        Assert.Equal([AzureScanTarget.Subscription(First), AzureScanTarget.Subscription(Second)], settings.Targets);
    }

    [Fact]
    public void Subscriptions_and_management_groups_can_be_indexed_values()
    {
        var settings = Read(
            ("QDay:ScanJob:Subscriptions:0", First),
            ("QDay:ScanJob:ManagementGroups:0", "mg-example"),
            ("QDay:ScanJob:ManagementGroups:1", "mg-other"));

        Assert.Equal(
            [AzureScanTarget.Subscription(First), AzureScanTarget.ManagementGroup("mg-example"), AzureScanTarget.ManagementGroup("mg-other")],
            settings.Targets);
    }

    [Theory]
    [InlineData("all")]
    [InlineData("ALL")]
    [InlineData("")]
    public void All_and_an_empty_value_scan_every_subscription(string value)
    {
        Assert.Empty(Read(("QDay:ScanJob:Subscriptions", value)).Targets);
    }

    [Fact]
    public void All_cannot_be_combined_with_another_target()
    {
        Assert.Single(Invalid(("QDay:ScanJob:Subscriptions", $"all,{First}")));
        Assert.Single(Invalid(("QDay:ScanJob:Subscriptions", "all"), ("QDay:ScanJob:ManagementGroups", "mg-example")));
    }

    [Fact]
    public void An_invalid_subscription_is_refused_without_repeating_it()
    {
        var failure = Assert.Single(Invalid(("QDay:ScanJob:Subscriptions", $"{First},not-a-guid")));

        Assert.Contains("entry 2", failure, StringComparison.Ordinal);
        Assert.DoesNotContain("not-a-guid", failure, StringComparison.Ordinal);
    }

    [Fact]
    public void An_invalid_management_group_is_refused()
    {
        Assert.Single(Invalid(("QDay:ScanJob:ManagementGroups", "mg/with/slashes")));
    }

    [Fact]
    public void The_client_id_of_a_user_assigned_identity_comes_from_the_setting_or_from_azure_client_id()
    {
        Assert.Equal("setting", Read(("QDay:ScanJob:ManagedIdentityClientId", " setting "), ("AZURE_CLIENT_ID", "variable")).ManagedIdentityClientId);
        Assert.Equal("variable", Read(("AZURE_CLIENT_ID", "variable")).ManagedIdentityClientId);
        Assert.Null(Read(("AZURE_CLIENT_ID", "  ")).ManagedIdentityClientId);
    }

    [Theory]
    [InlineData(IdentityId)]
    [InlineData("/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/example-rg/providers/microsoft.managedidentity/userassignedidentities/example-identity")]
    public void A_user_assigned_identity_can_be_named_by_resource_id_and_then_azure_client_id_is_ignored(string resourceId)
    {
        var settings = Read(("QDay:ScanJob:ManagedIdentityResourceId", $" {resourceId} "), ("AZURE_CLIENT_ID", "variable"));

        Assert.Equal(new ResourceIdentifier(resourceId), settings.ManagedIdentityResourceId);
        Assert.Null(settings.ManagedIdentityClientId);
    }

    [Theory]
    [InlineData("/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/example-rg/providers/Microsoft.Storage/storageAccounts/example-account")]
    [InlineData("not-a-resource-id")]
    public void A_resource_id_of_another_type_or_not_an_id_is_refused_without_repeating_it(string value)
    {
        var failure = Assert.Single(Invalid(("QDay:ScanJob:ManagedIdentityResourceId", value)));

        Assert.Contains("ManagedIdentityResourceId", failure, StringComparison.Ordinal);
        Assert.DoesNotContain(value, failure, StringComparison.Ordinal);
    }

    [Fact]
    public void The_client_id_and_the_resource_id_cannot_both_be_set()
    {
        Assert.Single(Invalid(("QDay:ScanJob:ManagedIdentityClientId", "setting"), ("QDay:ScanJob:ManagedIdentityResourceId", IdentityId)));
    }

    [Fact]
    public void The_cloud_is_chosen_by_name()
    {
        Assert.Equal(ArmEnvironment.AzureGovernment, Read(("QDay:ScanJob:Cloud", "azuregovernment")).ArmEnvironment);
        Assert.Equal(ArmEnvironment.AzureChina, Read(("QDay:ScanJob:Cloud", " AzureChina ")).ArmEnvironment);
        Assert.Single(Invalid(("QDay:ScanJob:Cloud", "AzureGermany")));
    }

    [Fact]
    public void Reports_are_chosen_by_format_and_an_unknown_format_is_refused()
    {
        Assert.Equal(["sarif", "csv"], Read(("QDay:ScanJob:Reports", "SARIF,csv,sarif")).Reports.Select(writer => writer.Format));
        Assert.Single(Invalid(("QDay:ScanJob:Reports", "pdf")));
    }

    [Theory]
    [InlineData("ab")]
    [InlineData("Reports")]
    [InlineData("-reports")]
    [InlineData("reports-")]
    [InlineData("re--ports")]
    [InlineData("re_ports")]
    public void An_invalid_container_name_is_refused(string name)
    {
        Assert.Single(Invalid(("QDay:ScanJob:ContainerName", name)));
    }

    [Fact]
    public void A_container_name_is_taken_as_given()
    {
        Assert.Equal("qday-2", Read(("QDay:ScanJob:ContainerName", " qday-2 ")).ContainerName);
    }

    [Fact]
    public void The_storage_is_required_and_the_message_names_the_connection()
    {
        var failure = Assert.Single(Failures(Bind()));

        Assert.Contains("ConnectionStrings__blobs", failure, StringComparison.Ordinal);
        Assert.Contains("blob service URI or a connection string", failure, StringComparison.Ordinal);
        Assert.Single(Failures(Bind(("ConnectionStrings:blobs", "  "))));
    }

    [Fact]
    public void The_storage_is_a_blob_service_uri_or_a_connection_string()
    {
        Assert.Equal("https://example.blob.core.windows.net/", Read(("ConnectionStrings:blobs", " https://example.blob.core.windows.net/ ")).Storage);
        Assert.Equal("DefaultEndpointsProtocol=https;AccountName=example", Read(("ConnectionStrings:blobs", "DefaultEndpointsProtocol=https;AccountName=example")).Storage);
    }

    [Theory]
    [InlineData("http://")]
    [InlineData("https://")]
    [InlineData("HTTPS://not a uri")]
    public void A_storage_that_starts_like_a_uri_must_be_one_and_is_not_repeated(string value)
    {
        var failure = Assert.Single(Failures(Bind(("ConnectionStrings:blobs", value))));

        Assert.Contains("ConnectionStrings__blobs", failure, StringComparison.Ordinal);
        Assert.DoesNotContain(value, failure, StringComparison.Ordinal);
    }

    [Fact]
    public void Every_problem_is_reported_in_one_result()
    {
        var failures = Failures(Bind(
            ("QDay:ScanJob:Subscriptions", "not-a-guid"),
            ("QDay:ScanJob:ManagedIdentityClientId", "setting"),
            ("QDay:ScanJob:ManagedIdentityResourceId", IdentityId),
            ("QDay:ScanJob:Reports", "pdf"),
            ("QDay:ScanJob:ContainerName", "A"),
            ("QDay:ScanJob:Cloud", "mars")));

        Assert.Equal(6, failures.Count);
        Assert.Contains(failures, failure => failure.Contains("ConnectionStrings__blobs", StringComparison.Ordinal));
        Assert.Contains(failures, failure => failure.Contains("Subscriptions", StringComparison.Ordinal));
        Assert.Contains(failures, failure => failure.Contains("not both", StringComparison.Ordinal));
        Assert.Contains(failures, failure => failure.Contains("Reports", StringComparison.Ordinal));
        Assert.Contains(failures, failure => failure.Contains("ContainerName", StringComparison.Ordinal));
        Assert.Contains(failures, failure => failure.Contains("Cloud", StringComparison.Ordinal));
    }

    [Fact]
    public void The_options_of_the_azure_provider_get_the_targets_the_cloud_and_the_credential()
    {
        var settings = Read(("QDay:ScanJob:Subscriptions", First), ("QDay:ScanJob:ManagementGroups", "mg-example"), ("QDay:ScanJob:Cloud", "AzureGovernment"));
        var credential = new StubCredential();
        var options = new AzureScanOptions();

        settings.Apply(options, credential);

        Assert.Equal([AzureScanTarget.Subscription(First), AzureScanTarget.ManagementGroup("mg-example")], options.Targets);
        Assert.Equal(ArmEnvironment.AzureGovernment, options.ArmEnvironment);
        Assert.Same(credential, options.Credential);
    }

    [Fact]
    public void No_target_leaves_the_list_empty_which_the_provider_reads_as_every_subscription()
    {
        var options = new AzureScanOptions();

        Read().Apply(options, new StubCredential());

        Assert.Empty(options.Targets);
    }

    private sealed class StubCredential : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) => throw new NotSupportedException();

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) => throw new NotSupportedException();
    }
}

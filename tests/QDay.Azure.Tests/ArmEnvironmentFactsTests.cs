// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.ResourceManager;

namespace QDay.Azure.Tests;

/// <summary>
/// What QDay relies on in the SDK's <c>ArmEnvironment</c> (Azure.ResourceManager 1.14.0), pinned so that a new version of the package that changes it fails here
/// and not in the read-only guard.
/// </summary>
public class ArmEnvironmentFactsTests
{
    [Theory]
    [InlineData(TestEnvironments.Public, "https://management.azure.com/", "https://management.azure.com/", "https://management.azure.com//.default")]
    [InlineData(TestEnvironments.UsGovernment, "https://management.usgovcloudapi.net/", "https://management.usgovcloudapi.net", "https://management.usgovcloudapi.net/.default")]
    [InlineData(TestEnvironments.China, "https://management.chinacloudapi.cn/", "https://management.chinacloudapi.cn", "https://management.chinacloudapi.cn/.default")]
    public void The_three_built_in_values_have_these_endpoints_audiences_and_default_scopes(string name, string endpoint, string audience, string scope)
    {
        var environment = TestEnvironments.Arm(name);

        Assert.Equal(endpoint, environment.Endpoint.AbsoluteUri);
        Assert.Equal(audience, environment.Audience);
        Assert.Equal(scope, environment.DefaultScope);
    }

    [Fact]
    public void Germany_is_a_value_of_the_sdk_that_gives_no_warning_and_that_qday_does_not_know()
    {
        // This line compiles without a warning (warnings are errors in this project), so the field is not marked obsolete.
        var germany = ArmEnvironment.AzureGermany;

        Assert.Equal("https://management.microsoftazure.de/", germany.Endpoint.AbsoluteUri);
        Assert.NotEqual(ArmEnvironment.AzurePublicCloud, germany);
        Assert.NotEqual(ArmEnvironment.AzureGovernment, germany);
        Assert.NotEqual(ArmEnvironment.AzureChina, germany);
    }

    [Fact]
    public void Two_values_are_equal_when_the_endpoints_are_the_same_uri_and_the_audiences_are_the_same_text()
    {
        var pub = ArmEnvironment.AzurePublicCloud;

        // The endpoint is compared as a Uri: no trailing slash and a host in upper case are the same Uri.
        Assert.True(new ArmEnvironment(new Uri("https://management.azure.com"), "https://management.azure.com/") == pub);
        Assert.True(new ArmEnvironment(new Uri("https://MANAGEMENT.azure.com/"), "https://management.azure.com/").Equals(pub));

        // The audience is compared as text: a trailing slash and the casing count.
        Assert.False(new ArmEnvironment(new Uri("https://management.azure.com"), "https://management.azure.com") == pub);
        Assert.False(new ArmEnvironment(new Uri("https://management.azure.com"), "HTTPS://management.azure.com/") == pub);
        Assert.True(pub != ArmEnvironment.AzureGovernment);
    }

    [Fact]
    public void Default_holds_nothing_and_is_not_equal_to_a_built_in_value_but_comparing_it_with_itself_throws()
    {
        var empty = default(ArmEnvironment);

        Assert.Null(empty.Endpoint);
        Assert.Null(empty.Audience);
        Assert.Null(empty.DefaultScope);
        Assert.False(empty == ArmEnvironment.AzurePublicCloud);
        Assert.False(ArmEnvironment.AzurePublicCloud == empty);
        Assert.False(empty.Equals(ArmEnvironment.AzureGovernment));
        Assert.Throws<NullReferenceException>(() => empty == default(ArmEnvironment));
    }

    [Fact]
    public void The_constructor_refuses_a_null_endpoint_and_an_empty_or_white_space_audience_and_accepts_a_relative_endpoint()
    {
        var uri = new Uri("https://management.contoso.example");

        Assert.Throws<ArgumentNullException>(() => new ArmEnvironment(null!, "https://management.contoso.example"));
        Assert.Throws<ArgumentNullException>(() => new ArmEnvironment(uri, null!));
        Assert.Throws<ArgumentException>(() => new ArmEnvironment(uri, string.Empty));
        Assert.Throws<ArgumentException>(() => new ArmEnvironment(uri, "  "));
        Assert.False(new ArmEnvironment(new Uri("/management", UriKind.Relative), "x").Endpoint.IsAbsoluteUri);
    }

    [Theory]
    [InlineData("https://management.contoso.example x")]
    [InlineData("https://management.contoso.example\tx")]
    [InlineData("https://management.contoso.example\nx")]
    [InlineData("https://management.contoso.example\0x")]
    [InlineData("https://management.contoso.example\u007fx")]
    [InlineData("https://management.contoso.example\u00e9x")]
    public void The_constructor_accepts_an_audience_with_inner_white_space_and_control_characters_so_qday_has_its_own_rule(string audience)
    {
        var environment = new ArmEnvironment(new Uri("https://management.contoso.example"), audience);

        Assert.Equal(audience, environment.Audience);
        Assert.Equal(audience + "/.default", environment.DefaultScope);
    }

    [Fact]
    public void An_endpoint_with_user_information_or_a_fragment_equals_the_same_endpoint_without_them_by_the_sdk_equality()
    {
        var plain = TestEnvironments.Custom;

        Assert.True(new ArmEnvironment(new Uri("https://user@management.contoso.example/"), plain.Audience) == plain);
        Assert.True(new ArmEnvironment(new Uri("https://management.contoso.example/#x"), plain.Audience) == plain);
    }

    [Fact]
    public void The_default_scope_of_a_custom_value_is_the_audience_and_slash_dot_default()
    {
        var custom = TestEnvironments.Custom;

        Assert.Equal("https://management.contoso.example/", custom.Endpoint.AbsoluteUri);
        Assert.Equal("https://management.contoso.example", custom.Audience);
        Assert.Equal("https://management.contoso.example/.default", custom.DefaultScope);
    }

    [Fact]
    public void The_client_options_of_the_sdk_have_no_environment_until_one_is_set()
    {
        Assert.Null(new ArmClientOptions().Environment);
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Core;
using Azure.ResourceManager;
using Azure.Security.KeyVault.Certificates;
using Azure.Security.KeyVault.Keys;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>
/// The <c>ConfigureClientOptions</c> callback receives the real <c>ArmClientOptions</c>, and the environment on them decides the host of the read-only guard and the scope of the credential.
/// A callback may leave it alone or set the same value; any other value is refused when the scanner or provider is created.
/// </summary>
public class EnvironmentCallbackTests
{
    private static AzureScanOptions Options(Action<ArmClientOptions> change, bool custom = false)
    {
        var options = new AzureScanOptions
        {
            Credential = new FakeCredential(),
            ConfigureClientOptions = (_, clientOptions) =>
            {
                if (clientOptions is ArmClientOptions arm)
                {
                    change(arm);
                }
            },
        };
        if (custom)
        {
            options.ArmEnvironment = TestEnvironments.Custom;
            options.KeyVaultDnsSuffix = TestEnvironments.CustomSuffix;
        }

        return options;
    }

    [Fact]
    public void A_callback_that_sets_another_environment_is_refused_when_the_scanner_or_provider_is_created()
    {
        var options = Options(arm => arm.Environment = ArmEnvironment.AzureGovernment);

        var scanner = Assert.Throws<InvalidOperationException>(() => new AzureKeyVaultScanner(options));
        var provider = Assert.Throws<InvalidOperationException>(() => new AzureScanProvider(options));
        var settings = Assert.Throws<InvalidOperationException>(() => new AzureClientFactory(AzureSettings.Create(options)));

        Assert.All([scanner, provider, settings], exception => Assert.Contains("ArmClientOptions.Environment", exception.Message, StringComparison.Ordinal));
    }

    [Fact]
    public void A_callback_that_sets_the_public_cloud_under_the_custom_environment_is_refused()
    {
        var options = Options(arm => arm.Environment = ArmEnvironment.AzurePublicCloud, custom: true);

        Assert.Throws<InvalidOperationException>(() => new AzureKeyVaultScanner(options));
        Assert.Throws<InvalidOperationException>(() => new AzureScanProvider(options));
    }

    [Fact]
    public void A_callback_that_sets_another_custom_environment_is_refused()
    {
        var elsewhere = new ArmEnvironment(new Uri("https://management.elsewhere.example"), "https://management.contoso.example");

        Assert.Throws<InvalidOperationException>(() => new AzureKeyVaultScanner(Options(arm => arm.Environment = elsewhere, custom: true)));

        // The same endpoint with another audience is another environment too: the scope of the token would differ.
        var otherAudience = new ArmEnvironment(TestEnvironments.Custom.Endpoint, "https://management.other.example");

        Assert.Throws<InvalidOperationException>(() => new AzureKeyVaultScanner(Options(arm => arm.Environment = otherAudience, custom: true)));
    }

    [Fact]
    public void A_callback_that_clears_the_environment_or_sets_default_is_refused()
    {
        Assert.Throws<InvalidOperationException>(() => new AzureKeyVaultScanner(Options(arm => arm.Environment = null)));
        Assert.Throws<InvalidOperationException>(() => new AzureKeyVaultScanner(Options(arm => arm.Environment = default(ArmEnvironment))));
        Assert.Throws<InvalidOperationException>(() => new AzureKeyVaultScanner(Options(arm => arm.Environment = null, custom: true)));
        Assert.Throws<InvalidOperationException>(() => new AzureKeyVaultScanner(Options(arm => arm.Environment = default(ArmEnvironment), custom: true)));
    }

    [Fact]
    public void A_callback_that_leaves_the_environment_alone_is_accepted()
    {
        var seen = new List<ArmEnvironment?>();

        _ = new AzureKeyVaultScanner(Options(arm => seen.Add(arm.Environment)));
        _ = new AzureScanProvider(Options(arm => seen.Add(arm.Environment)));
        _ = new AzureKeyVaultScanner(Options(arm => seen.Add(arm.Environment), custom: true));

        // The callback sees the environment that is configured, on the real options.
        Assert.Equal([ArmEnvironment.AzurePublicCloud, ArmEnvironment.AzurePublicCloud, TestEnvironments.Custom], seen.Select(environment => environment!.Value));
    }

    [Theory]
    [InlineData("https://user@management.contoso.example/")]
    [InlineData("https://management.contoso.example/#x")]
    public void A_callback_that_sets_an_endpoint_with_user_information_or_a_fragment_is_refused_although_the_sdk_calls_it_equal(string endpoint)
    {
        var sameAudience = new ArmEnvironment(new Uri(endpoint), TestEnvironments.Custom.Audience);
        Assert.True(sameAudience == TestEnvironments.Custom);

        Assert.Throws<InvalidOperationException>(() => new AzureKeyVaultScanner(Options(arm => arm.Environment = sameAudience, custom: true)));
        Assert.Throws<InvalidOperationException>(() => new AzureScanProvider(Options(arm => arm.Environment = sameAudience, custom: true)));
    }

    [Fact]
    public void A_callback_that_sets_a_relative_endpoint_is_refused_and_nothing_else_is_thrown()
    {
        var relative = new ArmEnvironment(new Uri("/management", UriKind.Relative), TestEnvironments.Custom.Audience);

        Assert.Throws<InvalidOperationException>(() => new AzureKeyVaultScanner(Options(arm => arm.Environment = relative, custom: true)));
        Assert.Throws<InvalidOperationException>(() => new AzureScanProvider(Options(arm => arm.Environment = relative, custom: true)));
    }

    [Fact]
    public void A_callback_that_sets_the_same_value_is_accepted()
    {
        _ = new AzureKeyVaultScanner(Options(arm => arm.Environment = ArmEnvironment.AzurePublicCloud));
        _ = new AzureScanProvider(Options(arm => arm.Environment = ArmEnvironment.AzurePublicCloud));
        _ = new AzureKeyVaultScanner(Options(arm => arm.Environment = TestEnvironments.Custom, custom: true));

        // A value built again from the same text is the same, and so is the host in other casing: the AbsoluteUri of the endpoint is the same.
        _ = new AzureKeyVaultScanner(Options(arm => arm.Environment = new ArmEnvironment(new Uri("https://management.contoso.example"), "https://management.contoso.example"), custom: true));
        _ = new AzureScanProvider(Options(arm => arm.Environment = new ArmEnvironment(new Uri("https://management.contoso.example"), "https://management.contoso.example"), custom: true));
        _ = new AzureKeyVaultScanner(Options(arm => arm.Environment = new ArmEnvironment(new Uri("https://MANAGEMENT.contoso.example/"), "https://management.contoso.example"), custom: true));
        _ = new AzureScanProvider(Options(arm => arm.Environment = new ArmEnvironment(new Uri("https://MANAGEMENT.contoso.example/"), "https://management.contoso.example"), custom: true));
    }

    [Fact]
    public void A_callback_that_does_not_touch_the_arm_options_is_not_affected()
    {
        var options = new AzureScanOptions
        {
            Credential = new FakeCredential(),
            ConfigureClientOptions = (_, clientOptions) => clientOptions.Retry.MaxRetries = 0,
        };

        _ = new AzureKeyVaultScanner(options);
    }

    [Fact]
    public void The_callback_sees_the_options_of_each_client_once()
    {
        var seen = new List<Type>();
        var options = new AzureScanOptions
        {
            Credential = new FakeCredential(),
            ConfigureClientOptions = (_, clientOptions) => seen.Add(clientOptions.GetType()),
        };

        _ = new AzureKeyVaultScanner(options);

        // Each kind of client once, in whatever order the clients are built.
        Assert.Equal(
            [nameof(ArmClientOptions), nameof(CertificateClientOptions), nameof(KeyClientOptions)],
            seen.Select(type => type.Name).Order(StringComparer.Ordinal));
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Core;

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

using QDay.Azure.DependencyInjection;
using QDay.Core.DependencyInjection;
using QDay.Core.Scanning;

namespace QDay.Azure.Tests;

/// <summary>
/// Section 11.5 and 13.2: <c>AddAzure</c>. Most tests inspect the descriptors that the extensions register and call their factories with a service provider of the test's own,
/// which hands out what <c>AddQDay</c> asks for and records what the callbacks receive. The last tests build a real container (<c>Microsoft.Extensions.DependencyInjection</c>)
/// and resolve the engine from it.
/// </summary>
public class AzureDependencyInjectionTests
{
    private static IEnumerable<Func<IServiceProvider, object>> ProviderFactories(IServiceCollection services) =>
        services.Where(descriptor => descriptor.ServiceType == typeof(ScanProvider)).Select(descriptor => descriptor.ImplementationFactory!);

    private static List<ScanProvider> CreateProviders(IServiceCollection services, IServiceProvider serviceProvider) =>
        [.. ProviderFactories(services).Select(factory => (ScanProvider)factory(serviceProvider))];

    private static AzureScanProvider Single(IServiceCollection services, IServiceProvider? serviceProvider = null) =>
        Assert.IsType<AzureScanProvider>(Assert.Single(CreateProviders(services, serviceProvider ?? new TestServiceProvider())));

    private static QDayBuilder NewBuilder(out ServiceCollection services)
    {
        services = [];
        return services.AddQDay();
    }

    [Fact]
    public void The_overload_without_a_callback_adds_a_provider_with_the_default_options_and_returns_the_builder()
    {
        var builder = NewBuilder(out var services);

        var returned = builder.AddAzure();

        Assert.Same(builder, returned);
        var provider = Single(services);
        Assert.Equal(("azure", "azure"), (provider.Id, provider.Name));
        Assert.Equal(["azure.keyvault.certificates", "azure.keyvault.keys"], provider.Analyzers.Select(analyzer => analyzer.Descriptor.Id));
    }

    [Fact]
    public void The_callback_overload_runs_when_the_provider_is_created_and_not_when_it_is_added()
    {
        var builder = NewBuilder(out var services);
        var calls = 0;

        var returned = builder.AddAzure(options =>
        {
            calls++;
            options.ProviderName = "azure-one";
            options.MaxConcurrentVaults = 3;
        });

        Assert.Same(builder, returned);
        Assert.Equal(0, calls);
        var provider = Single(services);
        Assert.Equal(1, calls);
        Assert.Equal(("azure", "azure-one"), (provider.Id, provider.Name));
    }

    [Fact]
    public void The_callback_that_takes_the_service_provider_receives_that_service_provider_and_can_use_a_service_of_it()
    {
        var builder = NewBuilder(out var services);
        var credential = new FakeCredential();
        var host = new TestServiceProvider { Credential = credential };
        IServiceProvider? received = null;
        TokenCredential? resolved = null;

        var returned = builder.AddAzure((serviceProvider, options) =>
        {
            received = serviceProvider;
            resolved = (TokenCredential?)serviceProvider.GetService(typeof(TokenCredential));
            options.Credential = resolved;
            options.ProviderName = "azure-sp";
        });

        Assert.Same(builder, returned);
        Assert.Null(received);
        var provider = Single(services, host);
        Assert.Same(host, received);
        Assert.Same(credential, resolved);
        Assert.Equal("azure-sp", provider.Name);
    }

    [Fact]
    public void The_options_are_copied_when_the_provider_is_created_so_a_later_change_does_not_reach_it()
    {
        var builder = NewBuilder(out var services);
        AzureScanOptions? kept = null;
        builder.AddAzure(options =>
        {
            kept = options;
            options.ProviderName = "azure-copy";
            options.Targets.Add(AzureScanTarget.Subscription("11111111-1111-1111-1111-111111111111"));
        });
        var provider = Single(services);

        kept!.ProviderName = "changed";
        kept.Targets.Clear();

        Assert.Equal("azure-copy", provider.Name);
    }

    [Fact]
    public void Two_calls_with_different_names_add_two_providers_and_the_engine_accepts_them()
    {
        var builder = NewBuilder(out var services);
        builder.AddAzure(options => options.ProviderName = "azure-a").AddAzure((_, options) => options.ProviderName = "azure-b");

        var providers = CreateProviders(services, new TestServiceProvider());

        Assert.Equal(["azure-a", "azure-b"], providers.Select(provider => provider.Name));
        Assert.NotNull(new ScanEngine(providers));
    }

    [Fact]
    public void Two_calls_with_the_same_name_fail_when_the_engine_is_built()
    {
        var builder = NewBuilder(out var services);
        builder.AddAzure().AddAzure();

        var providers = CreateProviders(services, new TestServiceProvider());

        var exception = Assert.Throws<ArgumentException>(() => new ScanEngine(providers));
        Assert.Contains("azure", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void The_engine_registration_of_AddQDay_builds_an_engine_from_the_providers_of_the_container()
    {
        var builder = NewBuilder(out var services);
        builder.AddAzure(options => options.ProviderName = "azure-engine");
        var host = new TestServiceProvider();
        host.Providers.AddRange(CreateProviders(services, host));
        var factory = services.Single(descriptor => descriptor.ServiceType == typeof(ScanEngine)).ImplementationFactory!;

        var engine = Assert.IsType<ScanEngine>(factory(host));

        Assert.NotNull(engine);
    }

    [Fact]
    public void A_null_builder_or_a_null_callback_throws_an_argument_null_exception()
    {
        var builder = NewBuilder(out _);

        Assert.Throws<ArgumentNullException>(() => QDayAzureBuilderExtensions.AddAzure(null!));
        Assert.Throws<ArgumentNullException>(() => QDayAzureBuilderExtensions.AddAzure(null!, _ => { }));
        Assert.Throws<ArgumentNullException>(() => QDayAzureBuilderExtensions.AddAzure(null!, (_, _) => { }));
        Assert.Throws<ArgumentNullException>(() => builder.AddAzure((Action<AzureScanOptions>)null!));
        Assert.Throws<ArgumentNullException>(() => builder.AddAzure((Action<IServiceProvider, AzureScanOptions>)null!));
    }

    [Fact]
    public void Creating_the_provider_sends_no_request_and_asks_for_no_token()
    {
        using var harness = new AzureTestHarness();
        var builder = NewBuilder(out var services);
        builder.AddAzure((_, options) =>
        {
            options.Credential = harness.Credential;
            options.HttpClient = harness.HttpClient;
        });

        _ = Single(services);

        Assert.Empty(harness.Handler.Requests);
        Assert.Empty(harness.Credential.Requests);
    }

    // 11.3, in this order, and then the key analyzer after the certificate analyzer.
    [Fact]
    public void The_permissions_are_the_two_rows_of_the_provider_and_the_two_rows_of_each_analyzer_in_that_order()
    {
        var builder = NewBuilder(out var services);
        builder.AddAzure();
        var provider = Single(services);

        var rows = provider.DescribePermissions();

        Assert.Equal(6, rows.Count);
        Assert.All(rows, row => Assert.Equal("azure", row.ProviderId));
        Assert.Equal(
            [
                ((string?)null, "Microsoft.Resources/subscriptions/read", PermissionPlane.Management, "each subscription in scope", "Reader", (string?)null),
                ((string?)null, "Microsoft.Management/managementGroups/read", PermissionPlane.Management, "each management group named as a target", "Reader", (string?)null),
                ("azure.keyvault.certificates", "Microsoft.KeyVault/vaults/read", PermissionPlane.Management, "each subscription in scope", "Reader", (string?)null),
                ("azure.keyvault.certificates", "Microsoft.KeyVault/vaults/certificates/read", PermissionPlane.Data, "each Key Vault in scope", "Key Vault Reader", "Vault access policy with the certificate permissions Get and List"),
                ("azure.keyvault.keys", "Microsoft.KeyVault/vaults/read", PermissionPlane.Management, "each subscription in scope", "Reader", (string?)null),
                ("azure.keyvault.keys", "Microsoft.KeyVault/vaults/keys/read", PermissionPlane.Data, "each Key Vault in scope", "Key Vault Reader", "Vault access policy with the key permissions Get and List"),
            ],
            rows.Select(row => (row.AnalyzerId, row.Action, row.Plane, row.Scope, row.SuggestedRole, row.Alternative)));
    }

    [Fact]
    public void The_last_four_permissions_are_the_permissions_of_the_analyzer_descriptors_in_analyzer_order()
    {
        var builder = NewBuilder(out var services);
        builder.AddAzure();
        var provider = Single(services);

        var rows = provider.DescribePermissions();

        Assert.Equal(provider.Analyzers.SelectMany(analyzer => analyzer.Descriptor.Permissions), rows.Skip(2));
    }

    // B4: a real container. The tests above inspect descriptors and call the factories with a service provider of their own; these build a ServiceCollection, a real
    // service provider, and resolve the engine from it.

    private static void UseTheHarness(AzureScanOptions options, AzureTestHarness harness)
    {
        options.HttpClient = harness.HttpClient;
        options.ConfigureClientOptions = (_, clientOptions) => clientOptions.Retry.MaxRetries = 0;
    }

    [Fact]
    public async Task A_real_container_resolves_an_engine_that_scans_with_the_provider_under_its_name()
    {
        using var harness = new AzureTestHarness();
        var services = new ServiceCollection();
        services.AddQDay().AddAzure(options =>
        {
            options.ProviderName = "azure-container";
            options.Credential = harness.Credential;
            UseTheHarness(options, harness);
        });
        using var container = services.BuildServiceProvider();

        var engine = container.GetRequiredService<ScanEngine>();
        var result = await engine.RunAsync(null, TestContext.Current.CancellationToken);

        Assert.Equal(2, result.Scopes.Count);
        Assert.Equal(
            [("azure-container", "subscription", "azure.keyvault.certificates"), ("azure-container", "subscription", "azure.keyvault.keys")],
            result.Scopes.Select(outcome => (outcome.Scope.ProviderName, outcome.Scope.Kind, outcome.AnalyzerId)));
        Assert.Equal(19, result.Assets.Count);
        harness.AssertNoUnmatched();
    }

    [Fact]
    public void Two_calls_with_the_same_provider_name_fail_when_the_engine_is_resolved_from_a_real_container()
    {
        var services = new ServiceCollection();
        services.AddQDay().AddAzure(options => options.ProviderName = "azure-twice").AddAzure((_, options) => options.ProviderName = "azure-twice");
        using var container = services.BuildServiceProvider();

        var exception = Assert.Throws<ArgumentException>(() => container.GetRequiredService<ScanEngine>());

        Assert.Contains("azure-twice", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_overload_with_the_service_provider_receives_a_provider_of_the_container_and_a_credential_that_the_test_registered()
    {
        using var harness = new AzureTestHarness();
        var registered = new FakeCredential();
        var services = new ServiceCollection();
        services.AddSingleton<TokenCredential>(registered);
        IServiceProvider? received = null;
        TokenCredential? resolved = null;
        services.AddQDay().AddAzure((serviceProvider, options) =>
        {
            received = serviceProvider;
            resolved = serviceProvider.GetRequiredService<TokenCredential>();
            options.Credential = resolved;
            UseTheHarness(options, harness);
        });
        using var container = services.BuildServiceProvider();

        var engine = container.GetRequiredService<ScanEngine>();
        await engine.RunAsync(null, TestContext.Current.CancellationToken);

        Assert.NotNull(received);
        Assert.Same(registered, resolved);
        Assert.Same(registered, received.GetRequiredService<TokenCredential>());

        // The credential that the container gave is the one that the provider used, and not the default credential and not the one of the harness.
        Assert.NotEmpty(registered.Requests);
        Assert.Empty(harness.Credential.Requests);
    }

    // What the Core registration does: the provider is a singleton that is created when the engine (or the providers) is first resolved, and the engine is a singleton too. So the
    // callback of AddAzure and the callback of AddQDay run once for each container, when the engine is first resolved, and never again however often it is resolved.
    [Fact]
    public void The_callbacks_run_once_for_each_container_when_the_engine_is_first_resolved_and_not_before_or_again()
    {
        var azureCalls = 0;
        var engineCalls = 0;
        var services = new ServiceCollection();
        services
            .AddQDay((_, _) => engineCalls++)
            .AddAzure((_, options) =>
            {
                azureCalls++;
                options.ProviderName = "azure-once";
            });
        using var container = services.BuildServiceProvider();
        Assert.Equal((0, 0), (azureCalls, engineCalls));

        var first = container.GetRequiredService<ScanEngine>();
        Assert.Equal((1, 1), (azureCalls, engineCalls));

        var second = container.GetRequiredService<ScanEngine>();
        var providers = container.GetServices<ScanProvider>().ToArray();
        using var scope = container.CreateScope();
        var fromScope = scope.ServiceProvider.GetRequiredService<ScanEngine>();

        Assert.Same(first, second);
        Assert.Same(first, fromScope);
        Assert.Equal("azure-once", Assert.Single(providers).Name);
        Assert.Equal((1, 1), (azureCalls, engineCalls));

        // Another container has an engine and a provider of its own, and runs the callbacks for them.
        using var other = services.BuildServiceProvider();
        var otherEngine = other.GetRequiredService<ScanEngine>();
        Assert.NotSame(first, otherEngine);
        Assert.Equal((2, 2), (azureCalls, engineCalls));
    }

    // A service provider of the test's own: it hands out what AddQDay and the callbacks ask for.
    private sealed class TestServiceProvider : IServiceProvider
    {
        public TokenCredential? Credential { get; init; }

        public List<ScanProvider> Providers { get; } = [];

        public object? GetService(Type serviceType)
        {
            if (serviceType == typeof(IEnumerable<ScanProvider>))
            {
                return Providers;
            }

            if (serviceType == typeof(IOptions<ScanEngineOptions>))
            {
                return Options.Create(new ScanEngineOptions());
            }

            if (serviceType == typeof(TokenCredential))
            {
                return Credential;
            }

            return null;
        }
    }
}

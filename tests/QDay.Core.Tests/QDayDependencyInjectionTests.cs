// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

using QDay.Core.DependencyInjection;
using QDay.Core.Model;
using QDay.Core.Scanning;
using QDay.Core.Scoring;

namespace QDay.Core.Tests;

[Collection(ScanEngineSerial.Name)]
public class QDayDependencyInjectionTests
{
    private sealed record ProviderName(string Value);

    private static FakeProvider Working(string name) =>
        Fakes.Provider(name, (c, _) => Fakes.Examine(c, Fakes.Asset("asset-of-" + name)));

    [Fact]
    public async Task AddQDay_registers_a_singleton_engine_built_from_the_registered_providers()
    {
        var services = new ServiceCollection();
        services.AddQDay()
            .AddProvider(_ => Working("first"))
            .AddProvider(_ => Working("second"));
        await using var serviceProvider = services.BuildServiceProvider();

        var engine = serviceProvider.GetRequiredService<ScanEngine>();
        var result = await engine.RunAsync(cancellationToken: TestContext.Current.CancellationToken);

        Assert.Same(engine, serviceProvider.GetRequiredService<ScanEngine>());
        Assert.Equal(["asset-of-first", "asset-of-second"], result.Assets.Select(a => a.Id));
        Assert.Equal(ScanStatus.Complete, result.Status);
        Assert.Equal(ScoringWeights.Default, result.Weights);
    }

    [Fact]
    public void AddQDay_returns_a_builder_over_the_same_services()
    {
        var services = new ServiceCollection();

        var builder = services.AddQDay();

        Assert.Same(services, builder.Services);
    }

    [Fact]
    public async Task AddQDay_with_an_action_configures_the_options()
    {
        var weights = ScoringWeights.Default with { VulnerableAlgorithm = 41 };
        var services = new ServiceCollection();
        services.AddQDay(o => o.Weights = weights).AddProvider(_ => Working("p"));
        await using var serviceProvider = services.BuildServiceProvider();

        var result = await serviceProvider.GetRequiredService<ScanEngine>().RunAsync(cancellationToken: TestContext.Current.CancellationToken);

        Assert.Same(weights, result.Weights);
        Assert.Equal(51, Assert.Single(result.Findings).Score);
    }

    [Fact]
    public async Task AddQDay_with_an_action_that_reads_services_configures_the_options()
    {
        var weights = ScoringWeights.Default with { VulnerableAlgorithm = 43 };
        var services = new ServiceCollection();
        services.AddSingleton(weights);
        services.AddQDay((serviceProvider, o) => o.Weights = serviceProvider.GetRequiredService<ScoringWeights>())
            .AddProvider(_ => Working("p"));
        await using var serviceProvider = services.BuildServiceProvider();

        var result = await serviceProvider.GetRequiredService<ScanEngine>().RunAsync(cancellationToken: TestContext.Current.CancellationToken);

        Assert.Same(weights, result.Weights);
    }

    [Fact]
    public async Task AddQDay_twice_is_harmless()
    {
        var services = new ServiceCollection();
        services.AddQDay().AddProvider(_ => Working("p"));
        services.AddQDay();
        await using var serviceProvider = services.BuildServiceProvider();

        var engine = serviceProvider.GetRequiredService<ScanEngine>();

        Assert.Single(services, d => d.ServiceType == typeof(ScanEngine));
        Assert.Same(engine, serviceProvider.GetRequiredService<ScanEngine>());
        Assert.Single((await engine.RunAsync(cancellationToken: TestContext.Current.CancellationToken)).Assets);
    }

    [Fact]
    public void AddProvider_receives_the_service_provider()
    {
        IServiceProvider? received = null;
        var services = new ServiceCollection();
        services.AddSingleton(new ProviderName("from-di"));
        services.AddQDay().AddProvider(sp =>
        {
            received = sp;
            return Working(sp.GetRequiredService<ProviderName>().Value);
        });
        using var serviceProvider = services.BuildServiceProvider();

        _ = serviceProvider.GetRequiredService<ScanEngine>();

        Assert.NotNull(received);
        Assert.Equal("from-di", received.GetRequiredService<ProviderName>().Value);
        Assert.Contains(serviceProvider.GetServices<ScanProvider>(), p => p.Name == "from-di");
    }

    [Fact]
    public void The_engine_uses_the_registered_logger_factory()
    {
        var factory = new RecordingLoggerFactory();
        var services = new ServiceCollection();
        services.AddSingleton<ILoggerFactory>(factory);
        services.AddQDay().AddProvider(_ => Working("p"));
        using var serviceProvider = services.BuildServiceProvider();

        _ = serviceProvider.GetRequiredService<ScanEngine>();

        Assert.Contains("QDay.ScanEngine", factory.Categories);
    }

    private sealed class RecordingLoggerFactory : ILoggerFactory
    {
        public List<string> Categories { get; } = [];

        public void AddProvider(ILoggerProvider provider)
        {
        }

        public ILogger CreateLogger(string categoryName)
        {
            Categories.Add(categoryName);
            return Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;
        }

        public void Dispose()
        {
        }
    }
}

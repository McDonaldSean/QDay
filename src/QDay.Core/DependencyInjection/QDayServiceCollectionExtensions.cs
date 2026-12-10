// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

using QDay.Core.Scanning;

namespace QDay.Core.DependencyInjection;

/// <summary>Registers QDay in a service collection.</summary>
public static class QDayServiceCollectionExtensions
{
    /// <summary>Registers the <see cref="ScanEngine"/> as a singleton built from every registered <see cref="ScanProvider"/>. Calling it again changes nothing.</summary>
    /// <param name="services">The service collection.</param>
    /// <returns>A builder for adding providers.</returns>
    public static QDayBuilder AddQDay(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddOptions<ScanEngineOptions>();
        services.TryAddSingleton(static serviceProvider => new ScanEngine(
            serviceProvider.GetServices<ScanProvider>(),
            serviceProvider.GetRequiredService<IOptions<ScanEngineOptions>>().Value,
            serviceProvider.GetService<ILoggerFactory>()));

        return new QDayBuilder(services);
    }

    /// <summary>Registers the <see cref="ScanEngine"/> and configures its options.</summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">Changes the options.</param>
    /// <returns>A builder for adding providers.</returns>
    public static QDayBuilder AddQDay(this IServiceCollection services, Action<ScanEngineOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        var builder = services.AddQDay();
        services.Configure(configure);
        return builder;
    }

    /// <summary>Registers the <see cref="ScanEngine"/> and configures its options with access to other services.</summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">Changes the options; it receives the service provider so it can read other services.</param>
    /// <returns>A builder for adding providers.</returns>
    public static QDayBuilder AddQDay(this IServiceCollection services, Action<IServiceProvider, ScanEngineOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        var builder = services.AddQDay();
        services.AddOptions<ScanEngineOptions>().Configure<IServiceProvider>((options, serviceProvider) => configure(serviceProvider, options));
        return builder;
    }
}

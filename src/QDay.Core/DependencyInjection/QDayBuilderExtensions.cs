// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0


using Microsoft.Extensions.DependencyInjection;

using QDay.Core.Scanning;

namespace QDay.Core.DependencyInjection;

/// <summary>Adds providers to QDay.</summary>
public static class QDayBuilderExtensions
{
    /// <summary>Registers a provider. The factory receives the service provider, so it can obtain a token credential or any other registered service.</summary>
    /// <param name="builder">The builder.</param>
    /// <param name="factory">Creates the provider. It runs once, when the engine is first resolved.</param>
    /// <returns>The same builder.</returns>
    public static QDayBuilder AddProvider(this QDayBuilder builder, Func<IServiceProvider, ScanProvider> factory)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(factory);

        builder.Services.AddSingleton(factory);
        return builder;
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.DependencyInjection;

namespace QDay.Azure.DependencyInjection;

/// <summary>Adds the Azure provider to QDay.</summary>
/// <remarks>
/// Each call adds one more provider, so two calls need two different <see cref="AzureScanOptions.ProviderName"/> values: the scan engine refuses two providers with the same name
/// when it is resolved. No options type is registered in the container and nothing is resolved from it implicitly, not even a credential: a host that keeps a
/// <c>TokenCredential</c> in the container resolves it in the callback that receives the <see cref="IServiceProvider"/> and sets <see cref="AzureScanOptions.Credential"/>.
/// The provider is created when the engine is first resolved.
/// </remarks>
public static class QDayAzureBuilderExtensions
{
    /// <summary>Adds an Azure provider with the default options: every subscription that the default credential can see, in the public cloud.</summary>
    /// <param name="builder">The builder that <c>AddQDay</c> returned.</param>
    /// <returns>The same builder.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="builder"/> is <see langword="null"/>.</exception>
    public static QDayBuilder AddAzure(this QDayBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        return builder.AddProvider(static _ => new AzureScanProvider(new AzureScanOptions()));
    }

    /// <summary>Adds an Azure provider and lets <paramref name="configure"/> change its options.</summary>
    /// <param name="builder">The builder that <c>AddQDay</c> returned.</param>
    /// <param name="configure">Changes a new <see cref="AzureScanOptions"/>. It runs when the provider is created.</param>
    /// <returns>The same builder.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="builder"/> or <paramref name="configure"/> is <see langword="null"/>.</exception>
    public static QDayBuilder AddAzure(this QDayBuilder builder, Action<AzureScanOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(configure);

        return builder.AddProvider(_ =>
        {
            var options = new AzureScanOptions();
            configure(options);
            return new AzureScanProvider(options);
        });
    }

    /// <summary>Adds an Azure provider and lets <paramref name="configure"/> change its options with access to other services, for example to resolve a <c>TokenCredential</c>.</summary>
    /// <param name="builder">The builder that <c>AddQDay</c> returned.</param>
    /// <param name="configure">Receives the service provider and a new <see cref="AzureScanOptions"/>. It runs when the provider is created.</param>
    /// <returns>The same builder.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="builder"/> or <paramref name="configure"/> is <see langword="null"/>.</exception>
    public static QDayBuilder AddAzure(this QDayBuilder builder, Action<IServiceProvider, AzureScanOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(configure);

        return builder.AddProvider(serviceProvider =>
        {
            var options = new AzureScanOptions();
            configure(serviceProvider, options);
            return new AzureScanProvider(options);
        });
    }
}

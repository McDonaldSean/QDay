// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Core;
using Azure.Core.Pipeline;
using Azure.ResourceManager;
using Azure.Security.KeyVault.Certificates;

namespace QDay.Azure.Internal;

/// <summary>
/// Builds the Resource Manager client and the Key Vault certificate clients from the validated <see cref="AzureSettings"/>, once per scanner or provider.
/// Every client sends its requests through a <see cref="GuardedTransport"/> that is installed last, so nothing the caller's callback did can sit below
/// the read-only guard. Building the clients does no I/O and nothing here needs to be disposed.
/// </summary>
internal sealed class AzureClientFactory
{
    private readonly CertificateClientOptions _certificateOptions;

    /// <summary>Initializes a new instance of the <see cref="AzureClientFactory"/> class.</summary>
    /// <param name="settings">The validated settings.</param>
    /// <exception cref="InvalidOperationException">The caller's <c>ConfigureClientOptions</c> callback left an option in a state that is not allowed.</exception>
    public AzureClientFactory(AzureSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);

        Settings = settings;
        var guard = new ReadOnlyGuard(settings.Cloud);

        var armOptions = new ArmClientOptions { Environment = AzureEndpoints.GetArmEnvironment(settings.Cloud) };
        Prepare(armOptions, AzureClientKind.ResourceManager, settings, guard);

        // The service version is pinned on purpose: it is the one the recorded fixtures were made with.
        _certificateOptions = new CertificateClientOptions(CertificateClientOptions.ServiceVersion.V2026_04_01);
        Prepare(_certificateOptions, AzureClientKind.KeyVaultCertificates, settings, guard);

        ArmClient = new ArmClient(settings.Credential, null, armOptions);
    }

    /// <summary>Gets the settings the clients were built from.</summary>
    public AzureSettings Settings { get; }

    /// <summary>Gets the Resource Manager client. It is also the entry point to Resource Graph.</summary>
    public ArmClient ArmClient { get; }

    /// <summary>Creates a certificate client for one vault. All of them are built from the same, guarded options.</summary>
    /// <param name="vaultUri">The vault URI.</param>
    /// <returns>The client.</returns>
    public CertificateClient CreateCertificateClient(Uri vaultUri)
    {
        ArgumentNullException.ThrowIfNull(vaultUri);

        return new CertificateClient(vaultUri, Settings.Credential, _certificateOptions);
    }

    private static void Prepare(ClientOptions options, AzureClientKind kind, AzureSettings settings, ReadOnlyGuard guard)
    {
        if (settings.HttpClient is not null)
        {
            options.Transport = new HttpClientTransport(settings.HttpClient);
        }

        options.AddPolicy(new RequestCountingPolicy(settings.ProviderName), HttpPipelinePosition.PerRetry);

        settings.ConfigureClientOptions?.Invoke(kind, options);

        CheckPostConditions(options, kind);

        // Last, so that whatever transport the callback left in place is wrapped.
        options.Transport = new GuardedTransport(options.Transport, guard);
    }

    private static void CheckPostConditions(ClientOptions options, AzureClientKind kind)
    {
        foreach (var name in options.Diagnostics.LoggedHeaderNames)
        {
            if (string.Equals(name, "*", StringComparison.Ordinal) || string.Equals(name, HttpHeader.Names.Authorization, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    $"ConfigureClientOptions made the {kind} client log the Authorization header, which holds a bearer token. Remove \"{name}\" from Diagnostics.LoggedHeaderNames.");
            }
        }

        if (options is CertificateClientOptions { DisableChallengeResourceVerification: true })
        {
            throw new InvalidOperationException(
                "ConfigureClientOptions turned off the Key Vault challenge resource verification, which stops a vault from asking for a token for another resource. Set DisableChallengeResourceVerification back to false.");
        }
    }
}

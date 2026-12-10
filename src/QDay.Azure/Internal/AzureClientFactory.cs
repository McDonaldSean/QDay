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
/// the read-only guard, and every client has a guard of its own: the Resource Manager client may reach only the Resource Manager host, and the client
/// of a vault may reach only that vault. Building the clients does no I/O and nothing here needs to be disposed.
/// <para>
/// The caller's <c>ConfigureClientOptions</c> callback sees the options objects and may keep them. The one <see cref="CertificateClientOptions"/>
/// object is shared by all vault clients, so whatever is done to it after the factory was built must not count: <see cref="CreateCertificateClient"/>
/// checks the forbidden settings again, and always overwrites the transport with the guarded transport of the vault, under a lock.
/// </para>
/// </summary>
internal sealed class AzureClientFactory
{
    private readonly Lock _gate = new();
    private readonly CertificateClientOptions _certificateOptions;
    private readonly HttpPipelineTransport _certificateInnerTransport;
    private readonly GuardedTransport _certificateDenyAllTransport;

    /// <summary>Initializes a new instance of the <see cref="AzureClientFactory"/> class.</summary>
    /// <param name="settings">The validated settings.</param>
    /// <exception cref="InvalidOperationException">The caller's <c>ConfigureClientOptions</c> callback left an option in a state that is not allowed.</exception>
    public AzureClientFactory(AzureSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);

        Settings = settings;

        var armOptions = new ArmClientOptions { Environment = AzureEndpoints.GetArmEnvironment(settings.Cloud) };
        Prepare(armOptions, AzureClientKind.ResourceManager, settings);
        armOptions.Transport = new GuardedTransport(armOptions.Transport, ReadOnlyGuard.ForResourceManager(settings.Cloud));

        // The service version is pinned on purpose: it is the one the recorded fixtures were made with.
        _certificateOptions = new CertificateClientOptions(CertificateClientOptions.ServiceVersion.V2026_04_01);
        Prepare(_certificateOptions, AzureClientKind.KeyVaultCertificates, settings);

        // The transport that is in place now (the caller's, or the HttpClient's, or the SDK's default) is the one every vault client sends through.
        // Between two calls of CreateCertificateClient the options carry a transport that refuses everything.
        _certificateInnerTransport = _certificateOptions.Transport;
        _certificateDenyAllTransport = new GuardedTransport(_certificateInnerTransport, ReadOnlyGuard.DenyAll(settings.Cloud));
        _certificateOptions.Transport = _certificateDenyAllTransport;

        ArmClient = new ArmClient(settings.Credential, null, armOptions);
    }

    /// <summary>Gets the settings the clients were built from.</summary>
    public AzureSettings Settings { get; }

    /// <summary>Gets the Resource Manager client. It is also the entry point to Resource Graph.</summary>
    public ArmClient ArmClient { get; }

    /// <summary>
    /// Creates the certificate client of one vault. The client can reach only that vault: its transport is the one transport the options held when the
    /// factory was built, wrapped in the guard of the vault. All vault clients are built from the same options object, so the work is done under a lock,
    /// the forbidden settings are checked again, and whatever transport was set on the options in the meantime is overwritten and ignored.
    /// </summary>
    /// <param name="vaultUri">The vault URI. It must be a vault URI of the configured cloud.</param>
    /// <returns>The client.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="vaultUri"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="vaultUri"/> is not a Key Vault URI of the configured cloud.</exception>
    /// <exception cref="InvalidOperationException">The client options that the <c>ConfigureClientOptions</c> callback received were changed afterwards to a state that is not allowed.</exception>
    public CertificateClient CreateCertificateClient(Uri vaultUri)
    {
        ArgumentNullException.ThrowIfNull(vaultUri);

        if (!VaultNames.TryParseVaultUri(vaultUri, Settings.Cloud, out var host))
        {
            throw new ArgumentException("The URI is not a Key Vault URI of the configured cloud.", nameof(vaultUri));
        }

        lock (_gate)
        {
            CheckPostConditions(_certificateOptions, AzureClientKind.KeyVaultCertificates, changedLater: true);

            _certificateOptions.Transport = new GuardedTransport(_certificateInnerTransport, ReadOnlyGuard.ForVault(Settings.Cloud, host));
            try
            {
                // The client builds its pipeline now and keeps the transport of its own vault.
                return new CertificateClient(new Uri("https://" + host + "/"), Settings.Credential, _certificateOptions);
            }
            finally
            {
                _certificateOptions.Transport = _certificateDenyAllTransport;
            }
        }
    }

    // Steps 1 to 5 for one options object: the transport of the HttpClient, the counting policy, the callback and the post-conditions.
    // The guarded transport is put on by the caller, because it depends on the kind of client.
    private static void Prepare(ClientOptions options, AzureClientKind kind, AzureSettings settings)
    {
        if (settings.HttpClient is not null)
        {
            options.Transport = new HttpClientTransport(settings.HttpClient);
        }

        options.AddPolicy(new RequestCountingPolicy(settings.ProviderName), HttpPipelinePosition.PerRetry);

        settings.ConfigureClientOptions?.Invoke(kind, options);

        CheckPostConditions(options, kind, changedLater: false);
    }

    private static void CheckPostConditions(ClientOptions options, AzureClientKind kind, bool changedLater)
    {
        foreach (var name in options.Diagnostics.LoggedHeaderNames)
        {
            if (string.Equals(name, "*", StringComparison.Ordinal) || string.Equals(name, HttpHeader.Names.Authorization, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    changedLater
                        ? $"The {kind} client options were changed after the scanner or provider was created: they now log the Authorization header, which holds a bearer token. Remove \"{name}\" from Diagnostics.LoggedHeaderNames, and do not keep the options object after ConfigureClientOptions returns."
                        : $"ConfigureClientOptions made the {kind} client log the Authorization header, which holds a bearer token. Remove \"{name}\" from Diagnostics.LoggedHeaderNames.");
            }
        }

        if (options is CertificateClientOptions { DisableChallengeResourceVerification: true })
        {
            throw new InvalidOperationException(
                changedLater
                    ? "The Key Vault client options were changed after the scanner or provider was created: the challenge resource verification, which stops a vault from asking for a token for another resource, is now turned off. Set DisableChallengeResourceVerification back to false, and do not keep the options object after ConfigureClientOptions returns."
                    : "ConfigureClientOptions turned off the Key Vault challenge resource verification, which stops a vault from asking for a token for another resource. Set DisableChallengeResourceVerification back to false.");
        }
    }
}

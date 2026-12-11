// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;

using Azure.Core;
using Azure.Core.Pipeline;
using Azure.Identity;
using Azure.ResourceManager;
using Azure.Security.KeyVault.Certificates;
using Azure.Security.KeyVault.Keys;

namespace QDay.Azure.Internal;

/// <summary>
/// Builds the Resource Manager client, the Key Vault certificate clients and the Key Vault key clients from the validated <see cref="AzureSettings"/>, once per scanner or provider.
/// Every client sends its requests through a <see cref="GuardedTransport"/> that wraps whatever transport is in place after the caller's
/// <c>ConfigureClientOptions</c> callback has run (the caller's own, the one of its <c>HttpClient</c>, or the SDK's default). The guard is installed
/// last, so the callback's transport sits below the guard and receives only requests that the guard allowed. Every client has a guard of its own:
/// the Resource Manager client may reach only the Resource Manager host, and the client of a vault may reach only that vault, with the routes of its own kind (a certificate client the certificate routes, a key client the key routes).
/// Building the clients does no I/O and nothing here needs to be disposed.
/// <para>
/// The caller's credential is wrapped once in a <see cref="CachingCredential"/> that all clients share, so that the credential is asked for one token per service and not one per client.
/// The chain of a client is: the client, then its audience check, then the cache, then the caller's credential.
/// </para>
/// <para>
/// Every client also has a credential of its own, a <see cref="AudienceCheckedCredential"/> that wraps the shared <see cref="CachingCredential"/> (which in turn wraps the caller's credential), that hands out a token for
/// the scope of its service only: the Resource Manager scope of the environment for the Resource Manager client, and the Key Vault scopes of the environment for the vault clients (certificates and keys alike, each through a wrapper of its own that names its client in a refusal).
/// A vault's challenge can therefore not make the Key Vault client ask the caller's credential for a token for another service. It still decides the tenant and the
/// claims of the token request, and those are handed to the credential unchanged. A challenge that names a resource that the vault host does not belong to is
/// refused by the Key Vault client itself, before the credential is asked; see <see cref="AudienceCheckedCredential"/>. An exception of the caller's credential that
/// would be taken for an answer that cannot be read comes out as an <see cref="AuthenticationFailedException"/>.
/// </para>
/// <para>
/// The caller's <c>ConfigureClientOptions</c> callback sees the options objects and may keep them. The one <see cref="CertificateClientOptions"/>
/// object is shared by all certificate clients, and the one <see cref="KeyClientOptions"/> object by all key clients, so whatever is done to them after the factory was built must not count: <see cref="CreateCertificateClient"/> and <see cref="CreateKeyClient"/>
/// check the forbidden settings again, and always overwrite the transport with the guarded transport of the vault, under a lock. That catches a change that
/// was made earlier; it cannot catch a change that another thread makes at the very moment a client is built from the options. The callback, a policy it added and
/// a transport or an <c>HttpClient</c> that the host supplied run with the trust of the host, which holds the credential anyway (see <see cref="ReadOnlyGuard"/>).
/// </para>
/// </summary>
internal sealed class AzureClientFactory
{
    private const string Authorization = "Authorization";
    private const string AuxiliaryAuthorization = "x-ms-authorization-auxiliary";
    private const int MaxNameInMessage = 64;

    private readonly Lock _gate = new();
    private readonly CertificateClientOptions _certificateOptions;
    private readonly HttpPipelineTransport _certificateInnerTransport;
    private readonly GuardedTransport _certificateDenyAllTransport;
    private readonly KeyClientOptions _keyOptions;
    private readonly HttpPipelineTransport _keyInnerTransport;
    private readonly GuardedTransport _keyDenyAllTransport;
    private readonly AudienceCheckedCredential _keyVaultCredential;
    private readonly AudienceCheckedCredential _keyVaultKeyCredential;
    private readonly AudienceCheckedCredential _resourceManagerCredential;

    /// <summary>Initializes a new instance of the <see cref="AzureClientFactory"/> class.</summary>
    /// <param name="settings">The validated settings.</param>
    /// <exception cref="InvalidOperationException">The caller's <c>ConfigureClientOptions</c> callback left an option in a state that is not allowed.</exception>
    public AzureClientFactory(AzureSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);

        Settings = settings;

        var armOptions = new ArmClientOptions { Environment = settings.Environment.ArmEnvironment };
        Prepare(armOptions, AzureClientKind.ResourceManager, settings);
        armOptions.Transport = new GuardedTransport(armOptions.Transport, ReadOnlyGuard.ForResourceManager(settings.Environment));

        // The service version is pinned on purpose: it is the one the scanner was checked against on the live sandbox.
        _certificateOptions = new CertificateClientOptions(CertificateClientOptions.ServiceVersion.V2026_04_01);
        Prepare(_certificateOptions, AzureClientKind.KeyVaultCertificates, settings);

        // The transport that is in place now (the caller's, or the HttpClient's, or the SDK's default) is the one every vault client sends through.
        // Between two calls of CreateCertificateClient the options carry a transport that refuses everything.
        _certificateInnerTransport = _certificateOptions.Transport;
        _certificateDenyAllTransport = new GuardedTransport(_certificateInnerTransport, ReadOnlyGuard.DenyAll(settings.Environment));
        _certificateOptions.Transport = _certificateDenyAllTransport;

        // The key client is built the same way, from options of its own, pinned to the same service version.
        _keyOptions = new KeyClientOptions(KeyClientOptions.ServiceVersion.V2026_04_01);
        Prepare(_keyOptions, AzureClientKind.KeyVaultKeys, settings);
        _keyInnerTransport = _keyOptions.Transport;
        _keyDenyAllTransport = new GuardedTransport(_keyInnerTransport, ReadOnlyGuard.DenyAll(settings.Environment));
        _keyOptions.Transport = _keyDenyAllTransport;

        // One cache for the whole factory, shared by both kinds: the audience check of each client kind stands in front of it, so only a scope that passed the check reaches it.
        // The clock is the system clock and never a clock of the scoring.
        var tokens = new CachingCredential(settings.Credential, TimeProvider.System);
        _keyVaultCredential = CreateKeyVaultCredential(tokens, settings.Environment);
        _keyVaultKeyCredential = CreateKeyVaultCredential(tokens, settings.Environment, AzureClientKind.KeyVaultKeys);
        _resourceManagerCredential = CreateResourceManagerCredential(tokens, settings.Environment);
        ArmClient = new ArmClient(_resourceManagerCredential, null, armOptions);
    }

    /// <summary>
    /// Gets the credential that the clients of one kind are built with: the audience check of that kind, in front of the shared token cache. A test asks it for a
    /// token the way a client would, to see that each kind of client gets a token for its own service only. A client cannot be made to ask for another scope in
    /// a test, because the SDK itself refuses a challenge that names another service.
    /// </summary>
    /// <param name="kind">The kind of client.</param>
    /// <returns>The credential.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="kind"/> is not a kind of client.</exception>
    internal TokenCredential CredentialOf(AzureClientKind kind) => kind switch
    {
        AzureClientKind.ResourceManager => _resourceManagerCredential,
        AzureClientKind.KeyVaultCertificates => _keyVaultCredential,
        AzureClientKind.KeyVaultKeys => _keyVaultKeyCredential,
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, "Not a kind of client."),
    };

    /// <summary>
    /// Wraps a credential for the Resource Manager client: it hands out a token only for the Resource Manager scope of the environment, exactly
    /// <c>DefaultScope</c> of its <c>ArmEnvironment</c> (in the public cloud the recorded request is <c>https://management.azure.com//.default</c>). The scope of this client is not taken from a response.
    /// </summary>
    /// <param name="credential">The credential that the audience check wraps. The factory passes the shared token cache (<see cref="CachingCredential"/>), which wraps the caller's credential.</param>
    /// <param name="environment">The environment.</param>
    /// <returns>The wrapper.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="environment"/> is <see langword="null"/>.</exception>
    internal static AudienceCheckedCredential CreateResourceManagerCredential(TokenCredential credential, ResolvedEnvironment environment)
    {
        ArgumentNullException.ThrowIfNull(environment);
        return new AudienceCheckedCredential(credential, nameof(AzureClientKind.ResourceManager), [environment.ResourceManagerScope]);
    }

    /// <summary>
    /// Wraps a credential for the Key Vault clients: it hands out a token only for the Key Vault scopes of the environment. A vault's challenge decides the scope that the
    /// client asks for, and the two forms allowed here, <c>https://{suffix}/.default</c> and <c>https://{suffix}//.default</c>, are the ones a vault of the environment's
    /// suffix asks for. The Resource Manager scope is not among them.
    /// </summary>
    /// <param name="credential">The credential that the audience check wraps. The factory passes the shared token cache (<see cref="CachingCredential"/>), which wraps the caller's credential.</param>
    /// <param name="environment">The environment.</param>
    /// <param name="kind">The kind of vault client the wrapper is for. A refusal names it. The allowed scopes are the same for both kinds.</param>
    /// <returns>The wrapper.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="environment"/> is <see langword="null"/>.</exception>
    internal static AudienceCheckedCredential CreateKeyVaultCredential(TokenCredential credential, ResolvedEnvironment environment, AzureClientKind kind = AzureClientKind.KeyVaultCertificates)
    {
        ArgumentNullException.ThrowIfNull(environment);
        var name = kind == AzureClientKind.KeyVaultKeys ? nameof(AzureClientKind.KeyVaultKeys) : nameof(AzureClientKind.KeyVaultCertificates);
        return new AudienceCheckedCredential(credential, name, environment.KeyVaultScopes);
    }

    /// <summary>Gets the settings the clients were built from. <see cref="AzureSettings.Credential"/> is still the caller's own credential.</summary>
    public AzureSettings Settings { get; }

    /// <summary>Gets the Resource Manager client. It is also the entry point to Resource Graph.</summary>
    public ArmClient ArmClient { get; }

    /// <summary>
    /// Creates the certificate client of one vault. The client can reach only that vault: its transport is the one transport the options held when the
    /// factory was built, wrapped in the guard of the vault. All vault clients are built from the same options object, so the work is done under a lock,
    /// the forbidden settings are checked again, and whatever transport was set on the options in the meantime is overwritten and ignored.
    /// </summary>
    /// <param name="vaultUri">The vault URI. It must be a vault URI of the configured environment.</param>
    /// <returns>The client.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="vaultUri"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="vaultUri"/> is not a Key Vault URI of the configured environment.</exception>
    /// <exception cref="InvalidOperationException">The client options that the <c>ConfigureClientOptions</c> callback received were changed afterwards to a state that is not allowed.</exception>
    public CertificateClient CreateCertificateClient(Uri vaultUri)
    {
        ArgumentNullException.ThrowIfNull(vaultUri);

        if (!VaultNames.TryParseVaultUri(vaultUri, Settings.Environment, out var host))
        {
            throw new ArgumentException("The URI is not a Key Vault URI of the configured environment.", nameof(vaultUri));
        }

        lock (_gate)
        {
            CheckPostConditions(_certificateOptions, AzureClientKind.KeyVaultCertificates, Settings.Environment, changedLater: true);

            _certificateOptions.Transport = new GuardedTransport(_certificateInnerTransport, ReadOnlyGuard.ForCertificateVault(Settings.Environment, host));
            try
            {
                // The client builds its pipeline now and keeps the transport of its own vault.
                return new CertificateClient(new Uri("https://" + host + "/"), _keyVaultCredential, _certificateOptions);
            }
            finally
            {
                _certificateOptions.Transport = _certificateDenyAllTransport;
            }
        }
    }

    /// <summary>
    /// Creates the key client of one vault. It is built exactly like the certificate client (see <see cref="CreateCertificateClient"/>), from options of its own: the client can reach only that vault,
    /// with the key routes, and the forbidden settings of the options are checked again each time a client is built.
    /// </summary>
    /// <param name="vaultUri">The vault URI. It must be a vault URI of the configured environment.</param>
    /// <returns>The client.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="vaultUri"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="vaultUri"/> is not a Key Vault URI of the configured environment.</exception>
    /// <exception cref="InvalidOperationException">The client options that the <c>ConfigureClientOptions</c> callback received were changed afterwards to a state that is not allowed.</exception>
    public KeyClient CreateKeyClient(Uri vaultUri)
    {
        ArgumentNullException.ThrowIfNull(vaultUri);

        if (!VaultNames.TryParseVaultUri(vaultUri, Settings.Environment, out var host))
        {
            throw new ArgumentException("The URI is not a Key Vault URI of the configured environment.", nameof(vaultUri));
        }

        lock (_gate)
        {
            CheckPostConditions(_keyOptions, AzureClientKind.KeyVaultKeys, Settings.Environment, changedLater: true);

            _keyOptions.Transport = new GuardedTransport(_keyInnerTransport, ReadOnlyGuard.ForKeyVault(Settings.Environment, host));
            try
            {
                // The client builds its pipeline now and keeps the transport of its own vault.
                return new KeyClient(new Uri("https://" + host + "/"), _keyVaultKeyCredential, _keyOptions);
            }
            finally
            {
                _keyOptions.Transport = _keyDenyAllTransport;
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

        CheckPostConditions(options, kind, settings.Environment, changedLater: false);
    }

    private static void CheckPostConditions(ClientOptions options, AzureClientKind kind, ResolvedEnvironment environment, bool changedLater)
    {
        // The environment decides the Resource Manager host and scope that the guard and the credential wrapper were built from: the client must not be built with another one.
        if (options is ArmClientOptions armOptions && !environment.IsSameAs(armOptions.Environment))
        {
            throw new InvalidOperationException(
                "ConfigureClientOptions changed ArmClientOptions.Environment. The environment is set by AzureScanOptions.ArmEnvironment, which decides the host that the read-only guard allows and the scope that the credential may be asked for: set it there and leave ArmClientOptions.Environment as it is.");
        }

        foreach (var name in options.Diagnostics.LoggedHeaderNames)
        {
            CheckLoggedHeaderName(name, kind, changedLater);
        }

        if (options is CertificateClientOptions { DisableChallengeResourceVerification: true } or KeyClientOptions { DisableChallengeResourceVerification: true })
        {
            throw new InvalidOperationException(
                changedLater
                    ? "The Key Vault client options were changed after the scanner or provider was created: the challenge resource verification, which stops a vault from asking for a token for another resource, is now turned off. Set DisableChallengeResourceVerification back to false, and do not keep the options object after ConfigureClientOptions returns."
                    : "ConfigureClientOptions turned off the Key Vault challenge resource verification, which stops a vault from asking for a token for another resource. Set DisableChallengeResourceVerification back to false.");
        }
    }

    // The SDK compares the logged header names in a way that ignores some characters (a soft hyphen, a zero-width space, a trailing NUL), so a check of
    // the spelling is not enough. An entry is allowed only when it is a plain header name (letters, digits and the token punctuation), is not * (every
    // header), and is neither Authorization nor x-ms-authorization-auxiliary, compared with both the ordinal and the invariant-culture rules.
    private static void CheckLoggedHeaderName(string? name, AzureClientKind kind, bool changedLater)
    {
        var problem = FindLoggedHeaderNameProblem(name);
        if (problem is null)
        {
            return;
        }

        var shown = IsPrintableAscii(name) ? $" (\"{name}\")" : string.Empty;
        var what = problem switch
        {
            LoggedHeaderProblem.NotAHeaderName => $"holds an entry{shown} that is not a header name (only ASCII letters, digits and ! # $ % & ' * + - . ^ _ ` | ~ are allowed)",
            LoggedHeaderProblem.Everything => "logs every header with \"*\", which includes the Authorization header and its bearer token",
            _ => $"logs the {(IsSecretHeader(name!, Authorization) ? Authorization : AuxiliaryAuthorization)} header, which holds a bearer token",
        };
        var remove = problem == LoggedHeaderProblem.NotAHeaderName
            ? "Remove that entry from Diagnostics.LoggedHeaderNames."
            : $"Remove the entry{shown} from Diagnostics.LoggedHeaderNames.";

        throw new InvalidOperationException(
            changedLater
                ? $"The {kind} client options were changed after the scanner or provider was created: Diagnostics.LoggedHeaderNames {what}. {remove} Do not keep the options object after ConfigureClientOptions returns."
                : $"ConfigureClientOptions made the {kind} client options' Diagnostics.LoggedHeaderNames {what}. {remove}");
    }

    private static LoggedHeaderProblem? FindLoggedHeaderNameProblem(string? name)
    {
        if (string.IsNullOrEmpty(name))
        {
            return LoggedHeaderProblem.NotAHeaderName;
        }

        foreach (var c in name)
        {
            if (!char.IsAsciiLetterOrDigit(c) && "!#$%&'*+-.^_`|~".IndexOf(c, StringComparison.Ordinal) < 0)
            {
                return LoggedHeaderProblem.NotAHeaderName;
            }
        }

        if (string.Equals(name, "*", StringComparison.Ordinal))
        {
            return LoggedHeaderProblem.Everything;
        }

        return IsSecretHeader(name, Authorization) || IsSecretHeader(name, AuxiliaryAuthorization) ? LoggedHeaderProblem.SecretHeader : null;
    }

    private static bool IsSecretHeader(string name, string secret) =>
        string.Equals(name, secret, StringComparison.OrdinalIgnoreCase) || CultureInfo.InvariantCulture.CompareInfo.Compare(name, secret, CompareOptions.IgnoreCase) == 0;

    // The name goes into a message only when it is short printable ASCII: it comes from the host's code, but nothing is risked by showing less.
    private static bool IsPrintableAscii(string? text)
    {
        if (string.IsNullOrEmpty(text) || text.Length > MaxNameInMessage)
        {
            return false;
        }

        foreach (var c in text)
        {
            if (c is < ' ' or > '~')
            {
                return false;
            }
        }

        return true;
    }

    private enum LoggedHeaderProblem
    {
        NotAHeaderName,
        Everything,
        SecretHeader,
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Collections.ObjectModel;

using Azure.Core;
using Azure.Identity;

namespace QDay.Azure.Internal;

/// <summary>
/// An immutable, validated copy of <see cref="AzureScanOptions"/>. <see cref="AzureScanOptions"/> is mutable and belongs to the caller; everything
/// else in the provider reads this copy, so later changes to the options object have no effect. Creating it does no I/O.
/// </summary>
internal sealed class AzureSettings
{
    private AzureSettings(
        string providerName,
        ResolvedEnvironment environment,
        TokenCredential credential,
        HttpClient? httpClient,
        Action<AzureClientKind, ClientOptions>? configureClientOptions,
        IReadOnlyList<AzureScanTarget> targets,
        int maxConcurrentVaults,
        int? resourceGraphPageSize,
        bool probeTls)
    {
        ProviderName = providerName;
        Environment = environment;
        Credential = credential;
        HttpClient = httpClient;
        ConfigureClientOptions = configureClientOptions;
        Targets = targets;
        MaxConcurrentVaults = maxConcurrentVaults;
        ResourceGraphPageSize = resourceGraphPageSize;
        ProbeTls = probeTls;
    }

    /// <summary>Gets the provider name.</summary>
    public string ProviderName { get; }

    /// <summary>Gets the validated environment: the SDK environment, the Resource Manager host, the vault suffix and the token scopes.</summary>
    public ResolvedEnvironment Environment { get; }

    /// <summary>Gets the credential: the caller's, or the default credential of a built-in environment.</summary>
    public TokenCredential Credential { get; }

    /// <summary>Gets the HTTP client that carries the requests, if the caller gave one.</summary>
    public HttpClient? HttpClient { get; }

    /// <summary>Gets the callback that adjusts the client options, if the caller gave one.</summary>
    public Action<AzureClientKind, ClientOptions>? ConfigureClientOptions { get; }

    /// <summary>Gets the targets, without duplicates (the first occurrence is kept). It holds <see cref="AzureScanTarget.AllSubscriptions"/> when the caller gave none.</summary>
    public IReadOnlyList<AzureScanTarget> Targets { get; }

    /// <summary>Gets how many vaults are read at the same time.</summary>
    public int MaxConcurrentVaults { get; }

    /// <summary>Gets a value indicating whether the TLS endpoints are probed.</summary>
    public bool ProbeTls { get; }

    /// <summary>Gets the Resource Graph page size, or <see langword="null"/> to send none.</summary>
    public int? ResourceGraphPageSize { get; }

    /// <summary>Validates <paramref name="options"/> and copies it.</summary>
    /// <param name="options">The options to validate.</param>
    /// <returns>The settings.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">A value of <paramref name="options"/> is not valid; the message names it.</exception>
    public static AzureSettings Create(AzureScanOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        var providerName = options.ProviderName;
        var maxConcurrentVaults = options.MaxConcurrentVaults;
        var pageSize = options.ResourceGraphPageSize;

        if (string.IsNullOrWhiteSpace(providerName))
        {
            throw new ArgumentException("ProviderName must not be empty or white space.", nameof(options));
        }

        var environment = ResolvedEnvironment.Create(options.ArmEnvironment, options.KeyVaultDnsSuffix, nameof(options));

        if (maxConcurrentVaults < 1)
        {
            throw new ArgumentException("MaxConcurrentVaults must be at least 1.", nameof(options));
        }

        if (pageSize is < 1)
        {
            throw new ArgumentException("ResourceGraphPageSize must be at least 1 when it is set.", nameof(options));
        }

        var targets = CopyTargets(options.Targets, environment);

        var credential = options.Credential ?? CreateDefaultCredential(environment, options.TenantId, nameof(options));

        return new AzureSettings(
            providerName,
            environment,
            credential,
            options.HttpClient,
            options.ConfigureClientOptions,
            targets,
            maxConcurrentVaults,
            pageSize,
            options.ProbeTls);
    }

    private static ReadOnlyCollection<AzureScanTarget> CopyTargets(IList<AzureScanTarget> targets, ResolvedEnvironment environment)
    {
        if (targets.Count == 0)
        {
            return Array.AsReadOnly([AzureScanTarget.AllSubscriptions]);
        }

        var copy = new List<AzureScanTarget>(targets.Count);
        var seen = new HashSet<AzureScanTarget>();
        foreach (var target in targets)
        {
            if (target is null)
            {
                throw new ArgumentException("Targets must not contain null.", nameof(targets));
            }

            if (target.Kind == AzureScanTargetKind.KeyVault && !IsVaultOfEnvironment(target, environment))
            {
                throw new ArgumentException(
                    $"The Key Vault target {target} does not belong to the configured environment: its host must be a vault name followed by .{environment.VaultSuffix}.",
                    nameof(targets));
            }

            if (seen.Add(target))
            {
                copy.Add(target);
            }
        }

        return copy.AsReadOnly();
    }

    private static bool IsVaultOfEnvironment(AzureScanTarget target, ResolvedEnvironment environment)
    {
        const string Prefix = "https://";
        var id = target.Id;
        return id is not null
            && id.StartsWith(Prefix, StringComparison.Ordinal)
            && VaultNames.IsVaultHost(id[Prefix.Length..], environment);
    }

    private static DefaultAzureCredential CreateDefaultCredential(ResolvedEnvironment environment, string? tenantId, string paramName) =>
        new(CreateDefaultCredentialOptions(environment, tenantId, paramName));

    /// <summary>
    /// Builds the options of the default credential: the sign-in authority of the environment and, when one is given, the tenant. It is a method of its own so that a test can see
    /// what the credential is created with; the credential itself does not show it.
    /// </summary>
    /// <param name="environment">The environment. It must be one of the built-in ones, because only for those is the sign-in authority known.</param>
    /// <param name="tenantId">The tenant to sign in to, or <see langword="null"/> for the default of the credential.</param>
    /// <param name="paramName">The parameter name for the exception.</param>
    /// <returns>The options.</returns>
    /// <exception cref="ArgumentException">The environment is not one of the built-in ones.</exception>
    internal static DefaultAzureCredentialOptions CreateDefaultCredentialOptions(ResolvedEnvironment environment, string? tenantId, string paramName)
    {
        // The sign-in authority belongs to the credential, as it does in the SDK: QDay knows it only for the three built-in environments.
        if (environment.AuthorityHost is null)
        {
            throw new ArgumentException(
                "Credential must be set when ArmEnvironment is not one of the built-in environments (AzurePublicCloud, AzureGovernment, AzureChina): pass a credential that is set up for the environment, because QDay cannot know its sign-in authority.",
                paramName);
        }

        var credentialOptions = new DefaultAzureCredentialOptions { AuthorityHost = environment.AuthorityHost };
        if (tenantId is not null)
        {
            credentialOptions.TenantId = tenantId;
        }

        return credentialOptions;
    }
}

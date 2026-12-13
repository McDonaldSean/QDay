// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using Azure.Core;
using Azure.Identity;
using Azure.ResourceManager;

using QDay.Azure;

namespace QDay.Cli;

/// <summary>
/// What a credential is given, as chosen by <c>--credential</c>, <c>--cloud</c>, <c>--tenant</c> and the environment. The settings of a credential cannot be read back from the
/// credential, so the choice is made here, in a pure method, and a second method only creates the credential from this record.
/// </summary>
/// <param name="Kind">The kind of credential; <see cref="CredentialChoice.Default"/> means that no credential is created and QDay.Azure creates its own.</param>
/// <param name="TenantId">The tenant the credential is given, or <see langword="null"/> when the credential is given none: it is only set for <c>azure-cli</c> and <c>workload-identity</c>.</param>
/// <param name="AuthorityHost">The authority host of the cloud, or <see langword="null"/> when the credential is given none: it is only set for <c>environment</c> and <c>workload-identity</c>.</param>
/// <param name="ManagedIdentityClientId">The client ID of the user-assigned managed identity, or <see langword="null"/> for the system-assigned one (and for every other kind).</param>
internal sealed record CredentialPlan(CredentialChoice Kind, string? TenantId, Uri? AuthorityHost, string? ManagedIdentityClientId);

/// <summary>Builds the <see cref="AzureScanOptions"/> of a scan from the parsed command line. It does no I/O and sends nothing.</summary>
internal static class AzureOptionsFactory
{
    private const string ClientIdVariable = "AZURE_CLIENT_ID";

    /// <summary>Builds the options.</summary>
    /// <param name="settings">The parsed settings.</param>
    /// <param name="getEnvironmentVariable">Reads an environment variable.</param>
    /// <returns>The options.</returns>
    /// <exception cref="ArgumentException">A target or a credential setting is not valid.</exception>
    public static AzureScanOptions Create(ScanSettings settings, Func<string, string?> getEnvironmentVariable)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(getEnvironmentVariable);

        var options = new AzureScanOptions
        {
            ArmEnvironment = ToArmEnvironment(settings.Cloud),
            TenantId = settings.Tenant,
            ProbeTls = settings.ProbeTls,
            Credential = CreateCredential(PlanCredential(settings, getEnvironmentVariable)),
        };

        foreach (var subscription in settings.Subscriptions)
        {
            options.Targets.Add(AzureScanTarget.Subscription(subscription));
        }

        foreach (var managementGroup in settings.ManagementGroups)
        {
            options.Targets.Add(AzureScanTarget.ManagementGroup(managementGroup));
        }

        foreach (var vault in settings.Vaults)
        {
            options.Targets.Add(AzureScanTarget.KeyVault(ParseVaultUri(vault)));
        }

        return options;
    }

    /// <summary>Checks a <c>--subscription</c> value.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The message when the value is not valid, otherwise <see langword="null"/>.</returns>
    public static string? CheckSubscription(string value) => Check(() => AzureScanTarget.Subscription(value));

    /// <summary>Checks a <c>--management-group</c> value.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The message when the value is not valid, otherwise <see langword="null"/>.</returns>
    public static string? CheckManagementGroup(string value) => Check(() => AzureScanTarget.ManagementGroup(value));

    /// <summary>Checks a <c>--vault</c> value.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The message when the value is not valid, otherwise <see langword="null"/>.</returns>
    public static string? CheckVault(string value) => Check(() => AzureScanTarget.KeyVault(ParseVaultUri(value)));

    /// <summary>Checks a <c>--tenant</c> value: a tenant ID (a GUID) or a domain name, which is 1 to 255 characters, each an ASCII letter, a digit, <c>.</c> or <c>-</c>.</summary>
    /// <param name="value">The value.</param>
    /// <returns><see langword="true"/> when the value can be a tenant.</returns>
    public static bool IsTenant(string value)
    {
        ArgumentNullException.ThrowIfNull(value);

        if (value.Length is 0 or > 255)
        {
            return false;
        }

        foreach (var c in value)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '.' or '-'))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Chooses what the credential is given. It does no I/O and creates nothing.</summary>
    /// <param name="settings">The parsed settings.</param>
    /// <param name="getEnvironmentVariable">Reads an environment variable.</param>
    /// <returns>The choice.</returns>
    public static CredentialPlan PlanCredential(ScanSettings settings, Func<string, string?> getEnvironmentVariable)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(getEnvironmentVariable);

        return settings.Credential switch
        {
            CredentialChoice.AzureCli => new CredentialPlan(CredentialChoice.AzureCli, settings.Tenant, null, null),
            CredentialChoice.Environment => new CredentialPlan(CredentialChoice.Environment, null, AuthorityHost(settings.Cloud), null),
            CredentialChoice.WorkloadIdentity => new CredentialPlan(CredentialChoice.WorkloadIdentity, settings.Tenant, AuthorityHost(settings.Cloud), null),
            CredentialChoice.ManagedIdentity => new CredentialPlan(CredentialChoice.ManagedIdentity, null, null, SelectClientId(getEnvironmentVariable)),

            // QDay.Azure creates a DefaultAzureCredential for the cloud and the tenant.
            _ => new CredentialPlan(CredentialChoice.Default, null, null, null),
        };
    }

    // The user-assigned managed identity whose client ID is in AZURE_CLIENT_ID when that is set and is not white space (without the white space around it), otherwise the system-assigned one (null).
    private static string? SelectClientId(Func<string, string?> getEnvironmentVariable)
    {
        var clientId = getEnvironmentVariable(ClientIdVariable);
        return string.IsNullOrWhiteSpace(clientId) ? null : clientId.Trim();
    }

    // The one place where a word of the command line becomes the SDK's environment. The three are the built-in ones, for which QDay.Azure knows the vault suffix.
    private static ArmEnvironment ToArmEnvironment(CloudChoice cloud) => cloud switch
    {
        CloudChoice.UsGovernment => ArmEnvironment.AzureGovernment,
        CloudChoice.China => ArmEnvironment.AzureChina,
        _ => ArmEnvironment.AzurePublicCloud,
    };

    internal static Uri AuthorityHost(CloudChoice cloud) => cloud switch
    {
        CloudChoice.UsGovernment => AzureAuthorityHosts.AzureGovernment,
        CloudChoice.China => AzureAuthorityHosts.AzureChina,
        _ => AzureAuthorityHosts.AzurePublicCloud,
    };

    /// <summary>Creates the credential a plan describes, and does nothing else.</summary>
    /// <param name="plan">The plan.</param>
    /// <returns>The credential, or <see langword="null"/> for <see cref="CredentialChoice.Default"/>.</returns>
    public static TokenCredential? CreateCredential(CredentialPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);

        // What a credential was constructed with cannot be read back, so no test can see it: every arm must stay "a new credential from its options method and nothing else",
        // and what the options hold is tested on the methods that build them.
        return plan.Kind switch
        {
            CredentialChoice.AzureCli => new AzureCliCredential(CliOptions(plan)),
            CredentialChoice.Environment => new EnvironmentCredential(EnvironmentOptions(plan)),
            CredentialChoice.WorkloadIdentity => new WorkloadIdentityCredential(WorkloadOptions(plan)),
            CredentialChoice.ManagedIdentity => new ManagedIdentityCredential(ManagedIdentity(plan)),
            _ => null,
        };
    }

    /// <summary>Builds the options of the Azure CLI credential from the plan: the tenant of the plan, when it has one.</summary>
    /// <param name="plan">The plan.</param>
    /// <returns>The options.</returns>
    internal static AzureCliCredentialOptions CliOptions(CredentialPlan plan)
    {
        var options = new AzureCliCredentialOptions();
        if (plan.TenantId is not null)
        {
            options.TenantId = plan.TenantId;
        }

        return options;
    }

    /// <summary>Builds the options of the environment credential from the plan: the authority host of the plan, when it has one.</summary>
    /// <param name="plan">The plan.</param>
    /// <returns>The options.</returns>
    internal static EnvironmentCredentialOptions EnvironmentOptions(CredentialPlan plan)
    {
        var options = new EnvironmentCredentialOptions();
        if (plan.AuthorityHost is not null)
        {
            options.AuthorityHost = plan.AuthorityHost;
        }

        return options;
    }

    /// <summary>Builds the options of the workload identity credential from the plan: the authority host and the tenant of the plan, when it has them.</summary>
    /// <param name="plan">The plan.</param>
    /// <returns>The options.</returns>
    internal static WorkloadIdentityCredentialOptions WorkloadOptions(CredentialPlan plan)
    {
        var options = new WorkloadIdentityCredentialOptions();
        if (plan.AuthorityHost is not null)
        {
            options.AuthorityHost = plan.AuthorityHost;
        }

        if (plan.TenantId is not null)
        {
            options.TenantId = plan.TenantId;
        }

        return options;
    }

    /// <summary>Chooses the managed identity from the plan: the user-assigned one with the client ID of the plan, or the system-assigned one when the plan has none.</summary>
    /// <param name="plan">The plan.</param>
    /// <returns>The identity.</returns>
    internal static ManagedIdentityId ManagedIdentity(CredentialPlan plan) =>
        plan.ManagedIdentityClientId is null ? ManagedIdentityId.SystemAssigned : ManagedIdentityId.FromUserAssignedClientId(plan.ManagedIdentityClientId);

    private static Uri ParseVaultUri(string value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri))
        {
            throw new ArgumentException("The vault URI is not a valid absolute URI. Use the form https://name.vault.azure.net.", nameof(value));
        }

        return uri;
    }

    private static string? Check(Action create)
    {
        try
        {
            create();
            return null;
        }
        catch (ArgumentException ex)
        {
            // The message ends with the name of the parameter of the library method, which means nothing on a command line.
            return ConsoleText.WithoutParameterName(ex.Message);
        }
    }
}

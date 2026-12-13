// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using Azure.Core;
using Azure.Identity;
using Azure.ResourceManager;

using Microsoft.Extensions.Configuration;

using QDay.Azure;
using QDay.Reporting;

namespace QDay.ScanJob;

/// <summary>How the job signs in to Azure. There is no default credential on purpose: the job says which one it uses.</summary>
internal enum CredentialKind
{
    /// <summary>The Azure CLI login of the person who runs the job. For a run on a developer machine.</summary>
    AzureCli,

    /// <summary>The managed identity of the Azure resource the job runs in.</summary>
    ManagedIdentity,
}

/// <summary>
/// What one run of the job is told, read from the <c>QDay:ScanJob</c> section of the configuration (environment variables such as <c>QDay__ScanJob__Subscriptions</c> work too).
/// A list is one comma separated value or several indexed values. Nothing here is a secret.
/// </summary>
/// <param name="Targets">What to scan. Empty means every subscription the identity can see.</param>
/// <param name="Credential">How to sign in.</param>
/// <param name="ManagedIdentityClientId">The client ID of a user-assigned managed identity, or <see langword="null"/> for the system-assigned one.</param>
/// <param name="Reports">The report formats to write.</param>
/// <param name="ContainerName">The blob container the reports go to.</param>
/// <param name="ArmEnvironment">The Azure cloud.</param>
internal sealed record ScanJobSettings(
    IReadOnlyList<AzureScanTarget> Targets,
    CredentialKind Credential,
    string? ManagedIdentityClientId,
    IReadOnlyList<ReportWriter> Reports,
    string ContainerName,
    ArmEnvironment ArmEnvironment)
{
    /// <summary>The configuration section.</summary>
    public const string SectionName = "QDay:ScanJob";

    private const string AllWord = "all";
    private const string DefaultReports = "cbom,sarif,md,html,csv";
    private const string DefaultContainerName = "reports";
    private const string ClientIdVariable = "AZURE_CLIENT_ID";

    /// <summary>Reads the settings and checks them. Nothing is sent anywhere.</summary>
    /// <param name="configuration">The configuration of the host.</param>
    /// <returns>The settings.</returns>
    /// <exception cref="InvalidOperationException">A setting is not valid. The message says which and does not repeat its value.</exception>
    public static ScanJobSettings Read(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        var section = configuration.GetSection(SectionName);
        var subscriptions = ReadList(section.GetSection("Subscriptions"));
        var managementGroups = ReadList(section.GetSection("ManagementGroups"));

        return new ScanJobSettings(
            ReadTargets(subscriptions, managementGroups),
            ReadCredential(section["Credential"]),
            ReadClientId(section["ManagedIdentityClientId"] ?? configuration[ClientIdVariable]),
            ReadReports(section.GetSection("Reports")),
            ReadContainerName(section["ContainerName"]),
            ReadCloud(section["Cloud"]));
    }

    /// <summary>Creates the credential. The job never uses <c>DefaultAzureCredential</c>.</summary>
    /// <returns>The credential.</returns>
    public TokenCredential CreateCredential() => Credential switch
    {
        CredentialKind.ManagedIdentity => new ManagedIdentityCredential(
            ManagedIdentityClientId is null ? ManagedIdentityId.SystemAssigned : ManagedIdentityId.FromUserAssignedClientId(ManagedIdentityClientId)),
        _ => new AzureCliCredential(),
    };

    /// <summary>Sets what the Azure provider scans and how it signs in.</summary>
    /// <param name="options">The options of the provider.</param>
    /// <param name="credential">The credential.</param>
    public void Apply(AzureScanOptions options, TokenCredential credential)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(credential);

        options.ArmEnvironment = ArmEnvironment;
        options.Credential = credential;
        foreach (var target in Targets)
        {
            options.Targets.Add(target);
        }
    }

    private static List<AzureScanTarget> ReadTargets(List<string> subscriptions, List<string> managementGroups)
    {
        // "all" says on purpose what an empty list also means, so that scanning everything is never an accident of a missing value.
        var all = subscriptions.Concat(managementGroups).Any(value => string.Equals(value, AllWord, StringComparison.OrdinalIgnoreCase));
        if (all)
        {
            if (subscriptions.Count + managementGroups.Count != 1)
            {
                throw new InvalidOperationException("'all' cannot be combined with another subscription or management group.");
            }

            return [];
        }

        var targets = new List<AzureScanTarget>();
        for (var i = 0; i < subscriptions.Count; i++)
        {
            targets.Add(Create(() => AzureScanTarget.Subscription(subscriptions[i]), $"Subscriptions entry {i + 1} is not a subscription ID, a GUID written with hyphens."));
        }

        for (var i = 0; i < managementGroups.Count; i++)
        {
            targets.Add(Create(() => AzureScanTarget.ManagementGroup(managementGroups[i]), $"ManagementGroups entry {i + 1} is not a management group ID."));
        }

        return targets;
    }

    private static AzureScanTarget Create(Func<AzureScanTarget> create, string message)
    {
        try
        {
            return create();
        }
        catch (ArgumentException)
        {
            throw new InvalidOperationException(message);
        }
    }

    private static CredentialKind ReadCredential(string? value) => value?.Trim().ToLowerInvariant() switch
    {
        null or "" or "azure-cli" => CredentialKind.AzureCli,
        "managed-identity" => CredentialKind.ManagedIdentity,
        _ => throw new InvalidOperationException("Credential must be 'azure-cli' or 'managed-identity'."),
    };

    private static string? ReadClientId(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static ArmEnvironment ReadCloud(string? value) => value?.Trim().ToLowerInvariant() switch
    {
        null or "" or "public" => ArmEnvironment.AzurePublicCloud,
        "usgov" => ArmEnvironment.AzureGovernment,
        "china" => ArmEnvironment.AzureChina,
        _ => throw new InvalidOperationException("Cloud must be 'public', 'usgov' or 'china'."),
    };

    private static List<ReportWriter> ReadReports(IConfigurationSection section)
    {
        var formats = ReadList(section);
        if (formats.Count == 0)
        {
            formats = [.. DefaultReports.Split(',')];
        }

        var writers = new List<ReportWriter>();
        foreach (var format in formats)
        {
            var writer = ReportWriters.Find(format)
                ?? throw new InvalidOperationException($"Reports must be a list of: {string.Join(", ", ReportWriters.All.Select(w => w.Format))}.");
            if (!writers.Contains(writer))
            {
                writers.Add(writer);
            }
        }

        return writers;
    }

    // The rules of Azure: 3 to 63 characters, lower case letters, digits and hyphens, starting and ending with a letter or a digit, no two hyphens in a row.
    private static string ReadContainerName(string? value)
    {
        var name = string.IsNullOrWhiteSpace(value) ? DefaultContainerName : value.Trim();
        var valid = name.Length is >= 3 and <= 63
            && name.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c == '-')
            && char.IsAsciiLetterOrDigit(name[0])
            && char.IsAsciiLetterOrDigit(name[^1])
            && !name.Contains("--", StringComparison.Ordinal);
        return valid ? name : throw new InvalidOperationException("ContainerName must be 3 to 63 lower case letters, digits and hyphens, and start and end with a letter or a digit.");
    }

    private static List<string> ReadList(IConfigurationSection section)
    {
        var values = new List<string>();
        Add(values, section.Value);
        foreach (var child in section.GetChildren())
        {
            Add(values, child.Value);
        }

        return values;

        static void Add(List<string> values, string? value)
        {
            if (value is not null)
            {
                values.AddRange(value.Split([',', ';', ' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
            }
        }
    }
}

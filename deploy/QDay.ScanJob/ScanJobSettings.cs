// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using Azure.Core;
using Azure.Identity;
using Azure.ResourceManager;

using Microsoft.Extensions.Configuration;

using QDay.Azure;
using QDay.Reporting;

namespace QDay.ScanJob;

/// <summary>
/// What one run of the job is told, read from the <c>QDay:ScanJob</c> section of the configuration (environment variables such as <c>QDay__ScanJob__Subscriptions</c> work too).
/// A list is one comma separated value or several indexed values. Nothing here is a secret.
/// </summary>
/// <param name="Targets">What to scan. Empty means every subscription the identity can see.</param>
/// <param name="ManagedIdentityClientId">The client ID of a user-assigned managed identity, used outside Development, or <see langword="null"/>. Not set together with the resource ID.</param>
/// <param name="ManagedIdentityResourceId">The resource ID of a user-assigned managed identity, used outside Development, or <see langword="null"/>. Not set together with the client ID.</param>
/// <param name="Reports">The report formats to write.</param>
/// <param name="ContainerName">The blob container the reports go to.</param>
/// <param name="ArmEnvironment">The Azure cloud.</param>
internal sealed record ScanJobSettings(
    IReadOnlyList<AzureScanTarget> Targets,
    string? ManagedIdentityClientId,
    ResourceIdentifier? ManagedIdentityResourceId,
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
    private static readonly ResourceType UserAssignedIdentityType = new("Microsoft.ManagedIdentity/userAssignedIdentities");

    /// <summary>Reads the settings and checks them. Nothing is sent anywhere.</summary>
    /// <param name="configuration">The configuration of the host, which holds the environment variables.</param>
    /// <returns>The settings.</returns>
    /// <exception cref="InvalidOperationException">A setting is not valid. The message says which and does not repeat its value.</exception>
    public static ScanJobSettings Read(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        var section = configuration.GetSection(SectionName);
        var subscriptions = ReadList(section.GetSection("Subscriptions"));
        var managementGroups = ReadList(section.GetSection("ManagementGroups"));

        var clientId = ReadClientId(section["ManagedIdentityClientId"]);
        var resourceId = ReadResourceId(section["ManagedIdentityResourceId"]);
        if (clientId is not null && resourceId is not null)
        {
            throw new InvalidOperationException("Set ManagedIdentityClientId or ManagedIdentityResourceId, not both.");
        }

        // An explicit setting wins over the ambient variable, which the platform may set for another purpose.
        if (clientId is null && resourceId is null)
        {
            clientId = ReadClientId(configuration[ClientIdVariable]);
        }

        return new ScanJobSettings(
            ReadTargets(subscriptions, managementGroups),
            clientId,
            resourceId,
            ReadReports(section.GetSection("Reports")),
            ReadContainerName(section["ContainerName"]),
            ReadCloud(section["Cloud"]));
    }

    /// <summary>The managed identity to sign in with: the user-assigned one with the resource ID or the client ID, or the system-assigned one.</summary>
    public ManagedIdentityId ManagedIdentity =>
        ManagedIdentityResourceId is not null ? ManagedIdentityId.FromUserAssignedResourceId(ManagedIdentityResourceId)
        : ManagedIdentityClientId is not null ? ManagedIdentityId.FromUserAssignedClientId(ManagedIdentityClientId)
        : ManagedIdentityId.SystemAssigned;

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

    private static string? ReadClientId(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static ResourceIdentifier? ReadResourceId(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        return ResourceIdentifier.TryParse(value.Trim(), out var id) && id is not null && id.ResourceType == UserAssignedIdentityType
            ? id
            : throw new InvalidOperationException("ManagedIdentityResourceId is not the resource ID of a user-assigned managed identity.");
    }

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

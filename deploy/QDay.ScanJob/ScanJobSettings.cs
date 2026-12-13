// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using Azure.Core;
using Azure.Identity;
using Azure.ResourceManager;

using QDay.Azure;
using QDay.Reporting;

namespace QDay.ScanJob;

/// <summary>
/// What one run of the job is told, parsed from <see cref="ScanJobOptions"/>, which come from the <c>QDay:ScanJob</c> section of the configuration
/// (environment variables such as <c>QDay__ScanJob__Subscriptions</c> work too). Nothing here is a secret, except that the storage can be a connection string with a key.
/// </summary>
/// <param name="Targets">What to scan. Empty means every subscription the identity can see.</param>
/// <param name="ManagedIdentityClientId">The client ID of a user-assigned managed identity, used outside Development, or <see langword="null"/>. Not set together with the resource ID.</param>
/// <param name="ManagedIdentityResourceId">The resource ID of a user-assigned managed identity, used outside Development, or <see langword="null"/>. Not set together with the client ID.</param>
/// <param name="Reports">The report formats to write.</param>
/// <param name="ContainerName">The blob container the reports go to.</param>
/// <param name="ArmEnvironment">The Azure cloud.</param>
/// <param name="Storage">The storage: a blob service URI or a connection string.</param>
internal sealed record ScanJobSettings(
    IReadOnlyList<AzureScanTarget> Targets,
    string? ManagedIdentityClientId,
    ResourceIdentifier? ManagedIdentityResourceId,
    IReadOnlyList<ReportWriter> Reports,
    string ContainerName,
    ArmEnvironment ArmEnvironment,
    string Storage)
{
    private const string AllWord = "all";
    private const string DefaultReports = "cbom,sarif,md,html,csv";
    private const string DefaultContainerName = "reports";
    private static readonly Dictionary<string, ArmEnvironment> Clouds = new(StringComparer.OrdinalIgnoreCase)
    {
        [nameof(ArmEnvironment.AzurePublicCloud)] = ArmEnvironment.AzurePublicCloud,
        [nameof(ArmEnvironment.AzureGovernment)] = ArmEnvironment.AzureGovernment,
        [nameof(ArmEnvironment.AzureChina)] = ArmEnvironment.AzureChina,
    };

    private static readonly ResourceType UserAssignedIdentityType = new("Microsoft.ManagedIdentity/userAssignedIdentities");

    /// <summary>The managed identity to sign in with: the user-assigned one with the resource ID or the client ID, or the system-assigned one.</summary>
    public ManagedIdentityId ManagedIdentity =>
        ManagedIdentityResourceId is not null ? ManagedIdentityId.FromUserAssignedResourceId(ManagedIdentityResourceId)
        : ManagedIdentityClientId is not null ? ManagedIdentityId.FromUserAssignedClientId(ManagedIdentityClientId)
        : ManagedIdentityId.SystemAssigned;

    /// <summary>Names the type and nothing else. A record would print every value, and the storage can be a connection string with a key.</summary>
    /// <returns>The name of the type.</returns>
    public override string ToString() => nameof(ScanJobSettings);

    /// <summary>Parses the options. <see cref="ScanJobOptionsValidator"/> has already said what is wrong with them, when it is wrong. Nothing is sent anywhere.</summary>
    /// <param name="options">The options.</param>
    /// <returns>The settings.</returns>
    /// <exception cref="InvalidOperationException">A setting is not valid. The message says which and does not repeat its value.</exception>
    public static ScanJobSettings From(ScanJobOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        var (clientId, resourceId) = ReadIdentity(options.ManagedIdentityClientId, options.ManagedIdentityResourceId);
        return new ScanJobSettings(
            ReadTargets(options.Subscriptions, options.ManagementGroups),
            clientId,
            resourceId,
            ReadReports(options.Reports),
            ReadContainerName(options.ContainerName),
            ReadCloud(options.Cloud),
            ReadStorage(options.Storage));
    }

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

    internal static string ReadStorage(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new InvalidOperationException("The storage is not set. Set ConnectionStrings__blobs to a blob service URI or a connection string.");
        }

        // What starts like a URI must be one. Anything else is a connection string, which is checked when the client is created.
        var storage = value.Trim();
        var looksLikeUri = storage.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || storage.StartsWith("https://", StringComparison.OrdinalIgnoreCase);
        return looksLikeUri && !ReportBlobs.TryGetServiceUri(storage, out _)
            ? throw new InvalidOperationException("ConnectionStrings__blobs starts like a URI but is not an absolute blob service URI.")
            : storage;
    }

    internal static List<AzureScanTarget> ReadTargets(IReadOnlyList<string> subscriptions, IReadOnlyList<string> managementGroups)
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

    internal static (string? ClientId, ResourceIdentifier? ResourceId) ReadIdentity(string? clientIdValue, string? resourceIdValue)
    {
        var clientId = string.IsNullOrWhiteSpace(clientIdValue) ? null : clientIdValue.Trim();
        var resourceId = ReadResourceId(resourceIdValue);
        return clientId is not null && resourceId is not null
            ? throw new InvalidOperationException("Set ManagedIdentityClientId or ManagedIdentityResourceId, not both.")
            : (clientId, resourceId);
    }

    // The names of the Azure SDK for the clouds that QDay.Azure accepts (not AzureGermany, which is retired).
    internal static ArmEnvironment ReadCloud(string? value) =>
        string.IsNullOrWhiteSpace(value) ? ArmEnvironment.AzurePublicCloud
        : Clouds.TryGetValue(value.Trim(), out var cloud) ? cloud
        : throw new InvalidOperationException($"Cloud must be one of: {string.Join(", ", Clouds.Keys)}.");

    internal static List<ReportWriter> ReadReports(IReadOnlyList<string> formats)
    {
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
    internal static string ReadContainerName(string? value)
    {
        var name = string.IsNullOrWhiteSpace(value) ? DefaultContainerName : value.Trim();
        var valid = name.Length is >= 3 and <= 63
            && name.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c == '-')
            && char.IsAsciiLetterOrDigit(name[0])
            && char.IsAsciiLetterOrDigit(name[^1])
            && !name.Contains("--", StringComparison.Ordinal);
        return valid ? name : throw new InvalidOperationException("ContainerName must be 3 to 63 lower case letters, digits and hyphens, and start and end with a letter or a digit.");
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
}

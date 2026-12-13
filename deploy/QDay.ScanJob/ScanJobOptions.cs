// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using Microsoft.Extensions.Configuration;

namespace QDay.ScanJob;

/// <summary>
/// The settings of the job as configured, before anyone has checked them. <see cref="ScanJobOptionsValidator"/> checks them and
/// <see cref="ScanJobSettings.From"/> turns them into what the job uses. Nothing here is a secret, except that a storage connection string can hold a key.
/// </summary>
internal sealed class ScanJobOptions
{
    /// <summary>The configuration section.</summary>
    public const string SectionName = "QDay:ScanJob";

    /// <summary>The name of the connection that the host of the job gives the storage: <c>ConnectionStrings__blobs</c>.</summary>
    public const string StorageConnectionName = "blobs";

    private const string ClientIdVariable = "AZURE_CLIENT_ID";

    /// <summary>The subscription IDs to scan, or <c>all</c>.</summary>
    public IReadOnlyList<string> Subscriptions { get; set; } = [];

    /// <summary>The management groups whose subscriptions are scanned.</summary>
    public IReadOnlyList<string> ManagementGroups { get; set; } = [];

    /// <summary>The report formats, or none for all of them.</summary>
    public IReadOnlyList<string> Reports { get; set; } = [];

    /// <summary>The client ID of a user-assigned managed identity.</summary>
    public string? ManagedIdentityClientId { get; set; }

    /// <summary>The resource ID of a user-assigned managed identity.</summary>
    public string? ManagedIdentityResourceId { get; set; }

    /// <summary>The blob container the reports go to.</summary>
    public string? ContainerName { get; set; }

    /// <summary>The Azure cloud: <c>AzurePublicCloud</c>, <c>AzureGovernment</c> or <c>AzureChina</c>, the names of <c>ArmEnvironment</c> in the Azure SDK.</summary>
    public string? Cloud { get; set; }

    /// <summary>The storage: a blob service URI or a connection string (<c>ConnectionStrings__blobs</c>).</summary>
    public string? Storage { get; set; }

    /// <summary>
    /// Reads the options from the configuration by hand, so that nothing needs reflection. A list is one comma separated value or several indexed values.
    /// Nothing is checked here.
    /// </summary>
    /// <param name="options">The options to fill.</param>
    /// <param name="configuration">The configuration of the host, which holds the environment variables.</param>
    public static void Bind(ScanJobOptions options, IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(configuration);

        var section = configuration.GetSection(SectionName);
        options.Subscriptions = ReadList(section.GetSection(nameof(Subscriptions)));
        options.ManagementGroups = ReadList(section.GetSection(nameof(ManagementGroups)));
        options.Reports = ReadList(section.GetSection(nameof(Reports)));
        options.ManagedIdentityClientId = section[nameof(ManagedIdentityClientId)];
        options.ManagedIdentityResourceId = section[nameof(ManagedIdentityResourceId)];
        options.ContainerName = section[nameof(ContainerName)];
        options.Cloud = section[nameof(Cloud)];
        options.Storage = configuration.GetConnectionString(StorageConnectionName);

        // An explicit setting wins over the ambient variable, which the platform may set for another purpose.
        if (string.IsNullOrWhiteSpace(options.ManagedIdentityClientId) && string.IsNullOrWhiteSpace(options.ManagedIdentityResourceId))
        {
            options.ManagedIdentityClientId = configuration[ClientIdVariable];
        }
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

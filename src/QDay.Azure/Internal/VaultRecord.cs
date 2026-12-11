// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Text.Json;

namespace QDay.Azure.Internal;

/// <summary>One Key Vault as the vault query of <see cref="ResourceGraphQueries.Vaults"/> returns it.</summary>
internal sealed record VaultRecord
{
    /// <summary>Gets the Resource Manager ID of the vault.</summary>
    public required string Id { get; init; }

    /// <summary>Gets the vault name: the row's <c>name</c>, or the last segment of the ID when the row has none.</summary>
    public required string Name { get; init; }

    /// <summary>Gets the Azure region, if the row has one.</summary>
    public string? Location { get; init; }

    /// <summary>Gets the resource group, if the row has one.</summary>
    public string? ResourceGroup { get; init; }

    /// <summary>Gets the subscription ID in lower case.</summary>
    public required string SubscriptionId { get; init; }

    /// <summary>Gets the tenant ID, if the row has one.</summary>
    public string? TenantId { get; init; }

    /// <summary>Gets the vault URI (<c>https://{host}/</c>), or <see langword="null"/> unless the row's <c>vaultUri</c> is a valid vault URI of the configured environment.</summary>
    public Uri? VaultUri { get; init; }

    /// <summary>Gets whether the vault authorizes with Azure RBAC (<see langword="true"/>) or access policies (<see langword="false"/>), when known.</summary>
    public bool? RbacAuthorization { get; init; }

    /// <summary>Gets the public network access setting (<c>Enabled</c> or <c>Disabled</c>), if the row has one.</summary>
    public string? PublicNetworkAccess { get; init; }

    /// <summary>Gets the default action of the network rules (<c>Allow</c> or <c>Deny</c>), if the row has one.</summary>
    public string? NetworkDefaultAction { get; init; }

    /// <summary>Reads one row. A row without <c>id</c> or without a GUID <c>subscriptionId</c> is dropped.</summary>
    /// <param name="row">The row, a JSON object.</param>
    /// <param name="environment">The configured environment, which the vault URI must belong to.</param>
    /// <param name="record">The vault, or <see langword="null"/> when the row is dropped.</param>
    /// <returns><see langword="true"/> when the row was read.</returns>
    public static bool TryRead(JsonElement row, ResolvedEnvironment environment, [NotNullWhen(true)] out VaultRecord? record)
    {
        record = null;

        var id = GraphJson.GetString(row, "id");
        if (id is null || !GuidText.TryNormalize(GraphJson.GetString(row, "subscriptionId"), out var subscriptionId))
        {
            return false;
        }

        record = new VaultRecord
        {
            Id = id,
            Name = GraphJson.GetString(row, "name") ?? LastSegment(id),
            Location = GraphJson.GetString(row, "location"),
            ResourceGroup = GraphJson.GetString(row, "resourceGroup"),
            SubscriptionId = subscriptionId,
            TenantId = GraphJson.GetString(row, "tenantId"),
            VaultUri = ReadVaultUri(GraphJson.GetString(row, "vaultUri"), environment),
            RbacAuthorization = GraphJson.GetBoolean(row, "enableRbacAuthorization"),
            PublicNetworkAccess = GraphJson.GetString(row, "publicNetworkAccess"),
            NetworkDefaultAction = GraphJson.GetString(row, "networkDefaultAction"),
        };
        return true;
    }

    /// <summary>Reads every row of a result that is a JSON array, in order, and counts the rows that were dropped.</summary>
    /// <param name="rows">The <c>data</c> of the result, a JSON array. Anything else gives no rows.</param>
    /// <param name="environment">The configured environment.</param>
    /// <param name="dropped">The number of rows that were dropped.</param>
    /// <returns>The vaults.</returns>
    public static IReadOnlyList<VaultRecord> ReadAll(JsonElement rows, ResolvedEnvironment environment, out int dropped)
    {
        var records = new List<VaultRecord>();
        dropped = 0;
        if (rows.ValueKind != JsonValueKind.Array)
        {
            return records;
        }

        foreach (var row in rows.EnumerateArray())
        {
            if (TryRead(row, environment, out var record))
            {
                records.Add(record);
            }
            else
            {
                dropped++;
            }
        }

        return records;
    }

    private static Uri? ReadVaultUri(string? text, ResolvedEnvironment environment) =>
        text is not null
        && Uri.TryCreate(text, UriKind.Absolute, out var uri)
        && VaultNames.TryParseVaultUri(uri, environment, out var host)
            ? new Uri("https://" + host + "/")
            : null;

    private static string LastSegment(string id)
    {
        var slash = id.LastIndexOf('/');
        return slash >= 0 && slash < id.Length - 1 ? id[(slash + 1)..] : id;
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Core.Model;

/// <summary>Where an asset lives.</summary>
public sealed record AssetLocation
{
    /// <summary>Gets the provider kind: <c>azure</c>, <c>aws</c> or <c>local</c>.</summary>
    public required string ProviderId { get; init; }

    /// <summary>Gets the unique ID within the provider: an ARM ID, an ARN, a data-plane URL or a file path.</summary>
    public required string ResourceId { get; init; }

    /// <summary>Gets the resource type, for example <c>Microsoft.KeyVault/vaults/certificates</c>.</summary>
    public required string ResourceType { get; init; }

    /// <summary>Gets the tenant (Azure) or account (AWS), when known.</summary>
    public string? AccountId { get; init; }

    /// <summary>Gets the scan scope the asset was found under.</summary>
    public string? ScopeId { get; init; }

    /// <summary>Gets the resource that holds this one, for example the vault that holds a certificate.</summary>
    public string? ParentResourceId { get; init; }

    /// <summary>Gets the region, when it has one.</summary>
    public string? Region { get; init; }

    /// <summary>Creates a location for something that is not in a cloud, such as a file.</summary>
    /// <param name="description">A file path or other description; it becomes the resource ID.</param>
    /// <returns>A location with provider <c>local</c> and resource type <c>local</c>.</returns>
    /// <exception cref="ArgumentException"><paramref name="description"/> is null or empty.</exception>
    public static AssetLocation Local(string description)
    {
        ArgumentException.ThrowIfNullOrEmpty(description);
        return new AssetLocation { ProviderId = "local", ResourceId = description, ResourceType = "local" };
    }
}

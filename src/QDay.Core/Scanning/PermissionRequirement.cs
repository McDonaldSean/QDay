// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Core.Scanning;

/// <summary>The API surface a permission applies to.</summary>
public enum PermissionPlane
{
    /// <summary>Not stated.</summary>
    Unknown = 0,

    /// <summary>The management or control plane, such as Azure Resource Manager.</summary>
    Management = 1,

    /// <summary>The data plane of a service, such as the Key Vault data endpoint.</summary>
    Data = 2,
}

/// <summary>One permission a provider or analyzer needs in order to read a resource.</summary>
public sealed record PermissionRequirement
{
    /// <summary>Gets the ID of the provider that needs the permission.</summary>
    public required string ProviderId { get; init; }

    /// <summary>Gets the ID of the analyzer that needs the permission, or <see langword="null"/> when the provider itself needs it.</summary>
    public string? AnalyzerId { get; init; }

    /// <summary>Gets the action that must be allowed.</summary>
    public required string Action { get; init; }

    /// <summary>Gets the plane the action belongs to.</summary>
    public required PermissionPlane Plane { get; init; }

    /// <summary>Gets a plain description of where the permission is needed, for example <c>each Key Vault in scope</c>.</summary>
    public required string Scope { get; init; }

    /// <summary>Gets a built-in role that grants the permission, when there is one.</summary>
    public string? SuggestedRole { get; init; }

    /// <summary>Gets an equivalent way to grant the permission, for example the access-policy equivalent.</summary>
    public string? Alternative { get; init; }
}

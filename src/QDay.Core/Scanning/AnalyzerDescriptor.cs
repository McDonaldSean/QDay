// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Model;

namespace QDay.Core.Scanning;

/// <summary>Describes a <see cref="CryptoAnalyzer"/>: what it reads, where it applies and what it needs.</summary>
public sealed record AnalyzerDescriptor
{
    /// <summary>Gets the analyzer ID, for example <c>azure.keyvault.certificates</c>.</summary>
    public required string Id { get; init; }

    /// <summary>Gets the name to show to people.</summary>
    public required string DisplayName { get; init; }

    /// <summary>Gets the resource types the analyzer reads.</summary>
    public required IReadOnlyList<string> ResourceTypes { get; init; }

    /// <summary>Gets the <see cref="ScanScope.Kind"/> values the analyzer handles.</summary>
    public required IReadOnlyList<string> ScopeKinds { get; init; }

    /// <summary>Gets the permissions the analyzer needs.</summary>
    public IReadOnlyList<PermissionRequirement> Permissions { get; init; } = [];
}

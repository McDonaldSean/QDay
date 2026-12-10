// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Core.Model;

/// <summary>A resource the scanner could not read.</summary>
public sealed record SkippedResource
{
    /// <summary>Gets the name of the provider.</summary>
    public required string ProviderName { get; init; }

    /// <summary>Gets the resource ID.</summary>
    public required string ResourceId { get; init; }

    /// <summary>Gets the resource type.</summary>
    public required string ResourceType { get; init; }

    /// <summary>Gets why it was skipped.</summary>
    public required SkipReason Reason { get; init; }

    /// <summary>Gets a service error code. It is never a raw service message.</summary>
    public string? ErrorCode { get; init; }
}

/// <summary>A unit of scanning, such as a subscription or a vault.</summary>
public sealed record ScanScope
{
    /// <summary>Gets the name of the provider.</summary>
    public required string ProviderName { get; init; }

    /// <summary>Gets the provider-defined kind: <c>subscription</c>, <c>vault</c>, <c>account</c>, ...</summary>
    public required string Kind { get; init; }

    /// <summary>Gets the scope ID.</summary>
    public required string Id { get; init; }

    /// <summary>Gets the display name.</summary>
    public string? DisplayName { get; init; }

    /// <summary>Gets the tenant or account, when known.</summary>
    public string? AccountId { get; init; }

    /// <summary>Gets the ID of the parent scope.</summary>
    public string? ParentId { get; init; }
}

/// <summary>Something the caller asked for that could not be turned into scopes.</summary>
public sealed record UnresolvedTarget
{
    /// <summary>Gets the name of the provider.</summary>
    public required string ProviderName { get; init; }

    /// <summary>Gets the kind of target.</summary>
    public required string Kind { get; init; }

    /// <summary>Gets the target ID.</summary>
    public required string Id { get; init; }

    /// <summary>Gets why it could not be resolved.</summary>
    public required SkipReason Reason { get; init; }

    /// <summary>Gets a service error code or exception type name.</summary>
    public string? ErrorCode { get; init; }
}

/// <summary>The result of running one analyzer on one scope.</summary>
public sealed record ScopeOutcome
{
    /// <summary>Gets the scope.</summary>
    public required ScanScope Scope { get; init; }

    /// <summary>Gets the ID of the analyzer.</summary>
    public required string AnalyzerId { get; init; }

    /// <summary>Gets how far the analyzer got. <see cref="ScopeStatus.Partial"/> means it skipped something; <see cref="ScopeStatus.Failed"/> means it threw.</summary>
    public required ScopeStatus Status { get; init; }

    /// <summary>Gets the number of resources read successfully.</summary>
    public required int ResourcesExamined { get; init; }

    /// <summary>Gets the number of resources skipped.</summary>
    public required int ResourcesSkipped { get; init; }

    /// <summary>Gets the number of assets found.</summary>
    public required int AssetsFound { get; init; }

    /// <summary>Gets the exception type name when the analyzer failed.</summary>
    public string? ErrorCode { get; init; }
}

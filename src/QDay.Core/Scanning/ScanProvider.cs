// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Model;

namespace QDay.Core.Scanning;

/// <summary>One cloud configuration: it turns the caller's targets into scopes and owns the analyzers that read them.</summary>
public abstract class ScanProvider
{
    /// <summary>Gets the cloud kind, for example <c>azure</c> or <c>aws</c>.</summary>
    public abstract string Id { get; }

    /// <summary>Gets the name, which is unique within one engine. It is <see cref="Id"/> unless overridden.</summary>
    public virtual string Name => Id;

    /// <summary>Gets the analyzers the provider offers.</summary>
    public abstract IReadOnlyList<CryptoAnalyzer> Analyzers { get; }

    /// <summary>Resolves the scopes to scan.</summary>
    /// <param name="context">Where targets that cannot be resolved are reported.</param>
    /// <param name="cancellationToken">A token that is cancelled when the scan is stopped.</param>
    /// <returns>The scopes.</returns>
    public abstract IAsyncEnumerable<ScanScope> ResolveScopesAsync(ScopeResolutionContext context, CancellationToken cancellationToken);

    /// <summary>Describes the permissions the provider needs. It does no I/O.</summary>
    /// <returns>By default the permissions of every analyzer, in analyzer order.</returns>
    public virtual IReadOnlyList<PermissionRequirement> DescribePermissions()
    {
        var permissions = new List<PermissionRequirement>();
        foreach (var analyzer in Analyzers)
        {
            permissions.AddRange(analyzer.Descriptor.Permissions);
        }

        return permissions;
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

using QDay.Core.Model;

namespace QDay.Core.Scanning;

/// <summary>What a provider is given while it turns the caller's targets into scopes. Safe to use from several threads.</summary>
public sealed class ScopeResolutionContext
{
    private readonly Lock _lock = new();
    private readonly List<UnresolvedTarget> _unresolved = [];

    /// <summary>Initializes a new instance of the <see cref="ScopeResolutionContext"/> class.</summary>
    /// <param name="logger">The logger; nothing is logged when <see langword="null"/>.</param>
    /// <param name="runState">The state shared by the run; a new empty one when <see langword="null"/>.</param>
    public ScopeResolutionContext(ILogger? logger = null, ScanRunState? runState = null)
    {
        Logger = logger ?? NullLogger.Instance;
        RunState = runState ?? new ScanRunState();
    }

    /// <summary>Gets the logger.</summary>
    public ILogger Logger { get; }

    /// <summary>Gets the state shared by everything in the run; the analyzers of the run see the same instance.</summary>
    public ScanRunState RunState { get; }

    /// <summary>Gets a snapshot of the targets reported as unresolved so far, in the order they were reported.</summary>
    public IReadOnlyList<UnresolvedTarget> UnresolvedTargets
    {
        get
        {
            lock (_lock)
            {
                return _unresolved.ToArray();
            }
        }
    }

    /// <summary>Reports a target that could not be turned into scopes.</summary>
    /// <param name="target">The target.</param>
    public void Report(UnresolvedTarget target)
    {
        ArgumentNullException.ThrowIfNull(target);

        lock (_lock)
        {
            _unresolved.Add(target);
        }
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

using QDay.Core.Model;

namespace QDay.Core.Scanning;

/// <summary>What an analyzer is given for one scope, and where it reports what it finds. Safe to use from several threads.</summary>
public sealed class AnalyzerContext
{
    private readonly Lock _lock = new();
    private readonly List<CryptoAsset> _assets = [];
    private readonly List<SkippedResource> _skipped = [];
    private int _resourcesExamined;

    /// <summary>Initializes a new instance of the <see cref="AnalyzerContext"/> class.</summary>
    /// <param name="scope">The scope to analyze.</param>
    /// <param name="logger">The logger; nothing is logged when <see langword="null"/>.</param>
    /// <param name="runState">The state shared by the run; a new empty one when <see langword="null"/>.</param>
    public AnalyzerContext(ScanScope scope, ILogger? logger = null, ScanRunState? runState = null)
    {
        ArgumentNullException.ThrowIfNull(scope);

        Scope = scope;
        Logger = logger ?? NullLogger.Instance;
        RunState = runState ?? new ScanRunState();
    }

    /// <summary>Gets the scope to analyze.</summary>
    public ScanScope Scope { get; }

    /// <summary>Gets the logger.</summary>
    public ILogger Logger { get; }

    /// <summary>Gets the state shared by everything in the run: the same instance the provider saw during scope resolution.</summary>
    public ScanRunState RunState { get; }

    /// <summary>Gets a snapshot of the assets reported so far, in the order they were reported.</summary>
    public IReadOnlyList<CryptoAsset> Assets
    {
        get
        {
            lock (_lock)
            {
                return _assets.ToArray();
            }
        }
    }

    /// <summary>Gets a snapshot of the resources reported as skipped so far, in the order they were reported.</summary>
    public IReadOnlyList<SkippedResource> Skipped
    {
        get
        {
            lock (_lock)
            {
                return _skipped.ToArray();
            }
        }
    }

    /// <summary>Gets the number of resources reported as examined.</summary>
    public int ResourcesExamined => Volatile.Read(ref _resourcesExamined);

    /// <summary>Reports an asset.</summary>
    /// <param name="asset">The asset.</param>
    public void Report(CryptoAsset asset)
    {
        ArgumentNullException.ThrowIfNull(asset);

        lock (_lock)
        {
            _assets.Add(asset);
        }
    }

    /// <summary>Reports a resource that could not be read.</summary>
    /// <param name="skipped">The skipped resource.</param>
    public void Report(SkippedResource skipped)
    {
        ArgumentNullException.ThrowIfNull(skipped);

        lock (_lock)
        {
            _skipped.Add(skipped);
        }
    }

    /// <summary>
    /// Records that one resource was read successfully, even when it holds nothing of interest. Call it once per resource.
    /// The scan status depends on it: when pairs ran but none called it or reported an asset, the scan is <see cref="ScanStatus.NothingScanned"/> if there was any problem
    /// (a skipped resource, a failed pair or an unresolved target) and <see cref="ScanStatus.Complete"/> if there was none.
    /// </summary>
    public void ResourceExamined() => Interlocked.Increment(ref _resourcesExamined);
}

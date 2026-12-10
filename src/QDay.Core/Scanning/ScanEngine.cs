// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Runtime.ExceptionServices;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

using QDay.Core.Diagnostics;
using QDay.Core.Model;
using QDay.Core.Scoring;

namespace QDay.Core.Scanning;

/// <summary>Runs a scan: resolves scopes, runs each analyzer on the scopes it handles and scores what it finds.</summary>
public sealed class ScanEngine
{
    private readonly ScanProvider[] _providers;
    private readonly ScoringWeights _weights;
    private readonly int _maxConcurrentScopes;
    private readonly TimeProvider _timeProvider;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger _logger;

    /// <summary>Initializes a new instance of the <see cref="ScanEngine"/> class.</summary>
    /// <param name="providers">The providers to scan with. The order is kept for <see cref="DescribePermissions"/>.</param>
    /// <param name="options">The options, which are copied; <see langword="null"/> for the defaults.</param>
    /// <param name="loggerFactory">The logger factory; nothing is logged when <see langword="null"/>.</param>
    /// <exception cref="ArgumentException">There are no providers, two providers share a name, or <see cref="ScanEngineOptions.MaxConcurrentScopes"/> is below 1.</exception>
    public ScanEngine(IEnumerable<ScanProvider> providers, ScanEngineOptions? options = null, ILoggerFactory? loggerFactory = null)
    {
        ArgumentNullException.ThrowIfNull(providers);

        _providers = [.. providers];
        if (_providers.Length == 0)
        {
            throw new ArgumentException("At least one provider is required.", nameof(providers));
        }

        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var provider in _providers)
        {
            if (provider is null)
            {
                throw new ArgumentException("A provider is null.", nameof(providers));
            }

            if (!names.Add(provider.Name))
            {
                throw new ArgumentException($"Two providers are named '{provider.Name}'. Provider names must be unique.", nameof(providers));
            }
        }

        var copy = options ?? new ScanEngineOptions();
        _weights = copy.Weights ?? throw new ArgumentException("Weights is null.", nameof(options));
        _timeProvider = copy.TimeProvider ?? throw new ArgumentException("TimeProvider is null.", nameof(options));
        _maxConcurrentScopes = copy.MaxConcurrentScopes;
        if (_maxConcurrentScopes < 1)
        {
            throw new ArgumentException("MaxConcurrentScopes must be at least 1.", nameof(options));
        }

        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger("QDay.ScanEngine");
    }

    /// <summary>Describes the permissions the scan needs. It does no I/O.</summary>
    /// <returns>The permissions of each provider, providers in the order they were given.</returns>
    public IReadOnlyList<PermissionRequirement> DescribePermissions()
    {
        var permissions = new List<PermissionRequirement>();
        foreach (var provider in _providers)
        {
            permissions.AddRange(provider.DescribePermissions());
        }

        return permissions;
    }

    /// <summary>Runs the scan.</summary>
    /// <param name="progress">Receives a report after each (scope, analyzer) pair finishes. Reports arrive one at a time and in order, under a lock, so a slow handler delays the workers and a handler that throws aborts the scan with its exception.</param>
    /// <param name="cancellationToken">Cancels the scan.</param>
    /// <returns>The result of the scan.</returns>
    /// <exception cref="ScanIntegrityException">An analyzer or provider aborted the scan.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled before every pair had finished; a cancellation that arrives after the last pair finished is ignored.</exception>
    public async Task<ScanResult> RunAsync(IProgress<ScanProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        var startedAt = _timeProvider.GetUtcNow();
        using var scanActivity = QDayDiagnostics.ActivitySource.StartActivity("qday.scan");
        EngineLog.ScanStarted(_logger, _providers.Length);

        var runState = new ScanRunState();
        var unresolved = new List<UnresolvedTarget>();
        var resolved = new List<(ScanProvider Provider, ScanScope Scope)>();
        foreach (var provider in _providers)
        {
            await ResolveAsync(provider, runState, resolved, unresolved, cancellationToken).ConfigureAwait(false);
        }

        cancellationToken.ThrowIfCancellationRequested();

        var pairs = BuildPairs(resolved, unresolved);
        var results = await RunPairsAsync(pairs, runState, progress, cancellationToken).ConfigureAwait(false);

        var result = Assemble(results, unresolved, startedAt);
        EngineLog.ScanFinished(_logger, result.Status, result.Assets.Count, result.Findings.Count);
        return result;
    }

    private static bool TryReadAnalyzers(
        ScanProvider provider,
        out List<(CryptoAnalyzer Analyzer, AnalyzerDescriptor Descriptor)> analyzers,
        out string? errorCode)
    {
        analyzers = [];
        errorCode = null;
        try
        {
            foreach (var analyzer in provider.Analyzers)
            {
                analyzers.Add((analyzer, analyzer.Descriptor));
            }

            return true;
        }
        catch (Exception ex)
        {
            if (FindIntegrity(ex) is { } integrity)
            {
                ExceptionDispatchInfo.Capture(integrity).Throw();
            }

            // A provider whose Analyzers or an analyzer's Descriptor throws is treated like one whose scopes cannot be resolved.
            analyzers = [];
            errorCode = ex.GetType().Name;
            return false;
        }
    }

    // Finds the integrity failure in an exception however it is wrapped: the exception itself, any exception in its InnerException chain
    // (a wrapper that an analyzer, a provider or a library put around it) and every entry of an AggregateException. A refusal must stop
    // the scan; it must not become one failed scope because something caught it and threw another exception around it.
    private static ScanIntegrityException? FindIntegrity(Exception exception)
    {
        for (var current = exception; current is not null; current = current.InnerException)
        {
            if (current is ScanIntegrityException integrity)
            {
                return integrity;
            }

            if (current is AggregateException aggregate)
            {
                // Every entry is searched, not only the first one. The first one is also the InnerException, so the walk ends here.
                foreach (var inner in aggregate.InnerExceptions)
                {
                    if (FindIntegrity(inner) is { } found)
                    {
                        return found;
                    }
                }

                return null;
            }
        }

        return null;
    }

    private static List<Pair> BuildPairs(List<(ScanProvider Provider, ScanScope Scope)> resolved, List<UnresolvedTarget> unresolved)
    {
        var pairs = new List<Pair>();
        var analyzersByProvider = new Dictionary<ScanProvider, List<(CryptoAnalyzer Analyzer, AnalyzerDescriptor Descriptor)>>();
        foreach (var (provider, scope) in resolved)
        {
            if (!analyzersByProvider.TryGetValue(provider, out var analyzers))
            {
                if (!TryReadAnalyzers(provider, out analyzers, out var errorCode))
                {
                    unresolved.Add(new UnresolvedTarget
                    {
                        ProviderName = provider.Name,
                        Kind = "provider",
                        Id = provider.Name,
                        Reason = SkipReason.Error,
                        ErrorCode = errorCode,
                    });
                }

                analyzersByProvider[provider] = analyzers;
            }

            foreach (var (analyzer, descriptor) in analyzers)
            {
                if (HandlesKind(descriptor, scope.Kind))
                {
                    pairs.Add(new Pair(pairs.Count, provider, scope, analyzer, descriptor.Id));
                }
            }
        }

        return pairs;
    }

    private static bool HandlesKind(AnalyzerDescriptor descriptor, string kind)
    {
        foreach (var handled in descriptor.ScopeKinds)
        {
            if (string.Equals(handled, kind, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private async Task ResolveAsync(
        ScanProvider provider,
        ScanRunState runState,
        List<(ScanProvider Provider, ScanScope Scope)> resolved,
        List<UnresolvedTarget> unresolved,
        CancellationToken cancellationToken)
    {
        using var activity = QDayDiagnostics.ActivitySource.StartActivity("qday.resolve_scopes");
        activity?.SetTag("qday.provider", provider.Name);

        var context = new ScopeResolutionContext(_loggerFactory.CreateLogger("QDay.Providers." + provider.Name), runState);
        var count = 0;
        try
        {
            await foreach (var scope in provider.ResolveScopesAsync(context, cancellationToken).WithCancellation(cancellationToken).ConfigureAwait(false))
            {
                resolved.Add((provider, scope));
                count++;
            }

            EngineLog.ScopesResolved(_logger, provider.Name, count);
        }
        catch (ScanIntegrityException)
        {
            throw;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            if (FindIntegrity(ex) is { } integrity)
            {
                ExceptionDispatchInfo.Capture(integrity).Throw();
            }

            var errorType = ex.GetType().Name;
            activity?.SetStatus(ActivityStatusCode.Error, errorType);
            EngineLog.ResolutionFailed(_logger, provider.Name, errorType);
            EngineLog.ResolutionFailedDetail(_logger, ex, provider.Name);
            unresolved.Add(new UnresolvedTarget
            {
                ProviderName = provider.Name,
                Kind = "provider",
                Id = provider.Name,
                Reason = SkipReason.Error,
                ErrorCode = errorType,
            });
        }

        unresolved.AddRange(context.UnresolvedTargets);
    }

    private async Task<PairResult?[]> RunPairsAsync(List<Pair> pairs, ScanRunState runState, IProgress<ScanProgress>? progress, CancellationToken cancellationToken)
    {
        var state = new RunState(pairs.Count);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var parallelOptions = new ParallelOptions
        {
            MaxDegreeOfParallelism = _maxConcurrentScopes,
            CancellationToken = linked.Token,
        };

        try
        {
            await Parallel.ForEachAsync(
                pairs,
                parallelOptions,
                async (pair, token) =>
                {
                    PairResult result;
                    try
                    {
                        result = await RunPairAsync(pair, runState, token).ConfigureAwait(false);
                    }
                    catch (ScanIntegrityException ex)
                    {
                        Interlocked.CompareExchange(ref state.Integrity, ex, null);
                        await linked.CancelAsync().ConfigureAwait(false);
                        return;
                    }
                    catch (OperationCanceledException) when (token.IsCancellationRequested)
                    {
                        return;
                    }

                    state.Results[pair.Index] = result;
                    state.Report(progress, pairs.Count, result);
                }).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (state.Integrity is not null)
        {
            // The scan was stopped by a ScanIntegrityException, which is rethrown below.
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested && Array.TrueForAll(state.Results, r => r is not null))
        {
            // Every pair had finished before the cancellation was seen.
        }

        if (state.Integrity is { } integrity)
        {
            ExceptionDispatchInfo.Capture(integrity).Throw();
        }

        // A cancellation that arrives after the last pair has finished does not discard the finished result.
        if (Array.Exists(state.Results, r => r is null))
        {
            cancellationToken.ThrowIfCancellationRequested();
        }

        return state.Results;
    }

    private async Task<PairResult> RunPairAsync(Pair pair, ScanRunState runState, CancellationToken cancellationToken)
    {
        using var activity = QDayDiagnostics.ActivitySource.StartActivity("qday.analyze");
        if (activity is not null)
        {
            activity.SetTag("qday.provider", pair.Provider.Name);
            activity.SetTag("qday.scope.kind", pair.Scope.Kind);
            activity.SetTag("qday.scope.id", pair.Scope.Id);
            activity.SetTag("qday.analyzer", pair.AnalyzerId);
        }

        var context = new AnalyzerContext(pair.Scope, _loggerFactory.CreateLogger("QDay.Analyzers." + pair.AnalyzerId), runState);
        string? errorCode = null;
        try
        {
            await pair.Analyzer.AnalyzeAsync(context, cancellationToken).ConfigureAwait(false);
        }
        catch (ScanIntegrityException)
        {
            throw;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            if (FindIntegrity(ex) is { } integrity)
            {
                ExceptionDispatchInfo.Capture(integrity).Throw();
            }

            errorCode = ex.GetType().Name;
            activity?.SetStatus(ActivityStatusCode.Error, errorCode);
            EngineLog.AnalyzerFailed(_logger, pair.AnalyzerId, pair.Scope.Kind, pair.Scope.Id, errorCode);
            EngineLog.AnalyzerFailedDetail(_logger, ex, pair.AnalyzerId, pair.Scope.Kind, pair.Scope.Id);
        }

        var assets = context.Assets;
        var skipped = context.Skipped;
        var status = errorCode is not null
            ? ScopeStatus.Failed
            : skipped.Count > 0 ? ScopeStatus.Partial : ScopeStatus.Completed;

        return new PairResult(
            pair,
            new ScopeOutcome
            {
                Scope = pair.Scope,
                AnalyzerId = pair.AnalyzerId,
                Status = status,
                ResourcesExamined = context.ResourcesExamined,
                ResourcesSkipped = skipped.Count,
                AssetsFound = assets.Count,
                ErrorCode = errorCode,
            },
            assets,
            skipped);
    }

    private ScanResult Assemble(PairResult?[] results, List<UnresolvedTarget> unresolved, DateTimeOffset startedAt)
    {
        var finished = results
            .OfType<PairResult>()
            .OrderBy(r => r.Pair.Provider.Name, StringComparer.Ordinal)
            .ThenBy(r => r.Pair.Scope.Kind, StringComparer.Ordinal)
            .ThenBy(r => r.Pair.Scope.Id, StringComparer.Ordinal)
            .ThenBy(r => r.Pair.AnalyzerId, StringComparer.Ordinal)
            .ToList();

        var seen = new HashSet<string>(StringComparer.Ordinal);
        var assets = new List<(CryptoAsset Asset, string Provider)>();
        var skipped = new List<SkippedResource>();
        var outcomes = new List<ScopeOutcome>();
        foreach (var result in finished)
        {
            outcomes.Add(result.Outcome);
            skipped.AddRange(result.Skipped);
            foreach (var asset in result.Assets)
            {
                if (seen.Add(asset.Id))
                {
                    assets.Add((asset, result.Pair.Provider.Name));
                }
            }
        }

        var evaluator = new FindingEvaluator(_weights, _timeProvider);
        var findings = new List<Finding>();
        foreach (var (asset, provider) in assets)
        {
            QDayDiagnostics.RecordAsset(provider, asset.Kind);
            foreach (var finding in evaluator.Evaluate(asset))
            {
                QDayDiagnostics.RecordFinding(finding.Priority);
                findings.Add(finding);
            }
        }

        foreach (var item in skipped)
        {
            QDayDiagnostics.RecordSkipped(item.ProviderName, item.Reason);
        }

        var anyRead = outcomes.Any(o => o.ResourcesExamined > 0 || o.AssetsFound > 0);
        var anyProblem = skipped.Count > 0 || unresolved.Count > 0 || outcomes.Any(o => o.Status == ScopeStatus.Failed);
        var status = outcomes.Count == 0 || (!anyRead && anyProblem)
            ? ScanStatus.NothingScanned
            : anyRead && anyProblem ? ScanStatus.Partial : ScanStatus.Complete;

        return new ScanResult
        {
            Status = status,
            StartedAt = startedAt,
            CompletedAt = _timeProvider.GetUtcNow(),
            Assets = [.. assets.Select(a => a.Asset).OrderBy(a => a.Id, StringComparer.Ordinal)],
            Findings =
            [
                .. findings
                    .OrderByDescending(f => f.Score)
                    .ThenBy(f => f.RuleId, StringComparer.Ordinal)
                    .ThenBy(f => f.AssetId, StringComparer.Ordinal)
                    .ThenBy(f => f.Id, StringComparer.Ordinal),
            ],
            Skipped =
            [
                .. skipped
                    .OrderBy(s => s.ProviderName, StringComparer.Ordinal)
                    .ThenBy(s => s.ResourceId, StringComparer.Ordinal)
                    .ThenBy(s => s.Reason)
                    .ThenBy(s => s.ResourceType, StringComparer.Ordinal)
                    .ThenBy(s => s.ErrorCode, StringComparer.Ordinal),
            ],
            // Already in provider-name, scope-kind, scope-id, analyzer-id order, the same provider key that de-duplication uses.
            Scopes = [.. outcomes],
            UnresolvedTargets =
            [
                .. unresolved
                    .OrderBy(u => u.ProviderName, StringComparer.Ordinal)
                    .ThenBy(u => u.Kind, StringComparer.Ordinal)
                    .ThenBy(u => u.Id, StringComparer.Ordinal)
                    .ThenBy(u => u.Reason)
                    .ThenBy(u => u.ErrorCode, StringComparer.Ordinal),
            ],
            Weights = _weights,
        };
    }

    private sealed record Pair(int Index, ScanProvider Provider, ScanScope Scope, CryptoAnalyzer Analyzer, string AnalyzerId);

    private sealed record PairResult(Pair Pair, ScopeOutcome Outcome, IReadOnlyList<CryptoAsset> Assets, IReadOnlyList<SkippedResource> Skipped);

    private sealed class RunState(int pairCount)
    {
        private readonly Lock _lock = new();
        private int _completed;
        private int _assets;
        private int _skipped;

        public ScanIntegrityException? Integrity;

        public PairResult?[] Results { get; } = new PairResult?[pairCount];

        public void Report(IProgress<ScanProgress>? progress, int total, PairResult result)
        {
            // Reports are made under the lock so that they arrive one at a time with PairsCompleted rising by one.
            lock (_lock)
            {
                _completed++;
                _assets += result.Outcome.AssetsFound;
                _skipped += result.Outcome.ResourcesSkipped;
                progress?.Report(new ScanProgress
                {
                    PairsTotal = total,
                    PairsCompleted = _completed,
                    AssetsFound = _assets,
                    ResourcesSkipped = _skipped,
                    Scope = result.Pair.Scope,
                    AnalyzerId = result.Pair.AnalyzerId,
                });
            }
        }
    }
}

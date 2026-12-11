// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Runtime.CompilerServices;

using Microsoft.Extensions.Logging;

using QDay.Core.Model;
using QDay.Core.Scanning;

namespace QDay.Cli.Tests;

/// <summary>A clock that always returns the same instant.</summary>
internal sealed class FixedTimeProvider(DateTimeOffset now) : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => now;
}

/// <summary>An analyzer that does what the test tells it to.</summary>
internal sealed class FakeAnalyzer(Func<AnalyzerContext, CancellationToken, Task> body, IReadOnlyList<PermissionRequirement>? permissions = null, string id = FakeAnalyzer.AnalyzerId) : CryptoAnalyzer
{
    public const string AnalyzerId = "fake.analyzer";

    public override AnalyzerDescriptor Descriptor { get; } = new()
    {
        Id = id,
        DisplayName = "Fake analyzer",
        ResourceTypes = ["fake/type"],
        ScopeKinds = ["vault"],
        Permissions = permissions ?? [],
    };

    public override Task AnalyzeAsync(AnalyzerContext context, CancellationToken cancellationToken) => body(context, cancellationToken);
}

/// <summary>A provider that yields the given scopes and reports the given unresolved targets.</summary>
internal sealed class FakeProvider(
    IReadOnlyList<CryptoAnalyzer> analyzers,
    IReadOnlyList<ScanScope> scopes,
    IReadOnlyList<UnresolvedTarget> unresolved,
    IReadOnlyList<PermissionRequirement>? permissions = null) : ScanProvider
{
    public override string Id => "fake";

    public override IReadOnlyList<CryptoAnalyzer> Analyzers => analyzers;

    public override IReadOnlyList<PermissionRequirement> DescribePermissions() => permissions ?? base.DescribePermissions();

    public override async IAsyncEnumerable<ScanScope> ResolveScopesAsync(ScopeResolutionContext context, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        foreach (var target in unresolved)
        {
            context.Report(target);
        }

        foreach (var scope in scopes)
        {
            await Task.Yield();
            cancellationToken.ThrowIfCancellationRequested();
            yield return scope;
        }
    }
}

/// <summary>Describes what a fake scan finds, and builds a real scan engine that finds it.</summary>
internal sealed class FakeScan
{
    public static readonly DateTimeOffset Now = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

    public List<ScanScope> Scopes { get; } = [new() { ProviderName = "fake", Kind = "vault", Id = "scope-1", DisplayName = "Vault One" }];

    public List<CryptoAsset> Assets { get; } = [];

    public List<SkippedResource> Skipped { get; } = [];

    public List<UnresolvedTarget> Unresolved { get; } = [];

    public List<PermissionRequirement> Permissions { get; } = [];

    /// <summary>Gets or sets an exception the analyzer throws instead of reporting anything.</summary>
    public Exception? Throw { get; set; }

    /// <summary>Gets or sets what the analyzer does before it reports, for example a log line or a cancellation.</summary>
    public Action<AnalyzerContext>? Before { get; set; }

    /// <summary>Gets or sets the ID of a second analyzer that runs on every scope next to the first one, so that each scope has two outcomes. It examines one resource and reports nothing.</summary>
    public string? SecondAnalyzerId { get; set; }

    /// <summary>Gets or sets whether the second analyzer throws, so that a scope has one failed outcome of two.</summary>
    public bool SecondAnalyzerThrows { get; set; }

    public ScanEngine CreateEngine(ILoggerFactory loggerFactory)
    {
        List<CryptoAnalyzer> analyzers = [new FakeAnalyzer(AnalyzeAsync, Permissions.Count == 0 ? null : Permissions)];
        if (SecondAnalyzerId is not null)
        {
            analyzers.Add(new FakeAnalyzer(AnalyzeSecondAsync, null, SecondAnalyzerId));
        }

        var provider = new FakeProvider(analyzers, Scopes, Unresolved, Permissions.Count == 0 ? null : Permissions);
        return new ScanEngine([provider], new ScanEngineOptions { TimeProvider = new FixedTimeProvider(Now) }, loggerFactory);
    }

    private Task AnalyzeSecondAsync(AnalyzerContext context, CancellationToken cancellationToken)
    {
        if (SecondAnalyzerThrows)
        {
            throw new InvalidOperationException("The second analyzer failed.");
        }

        cancellationToken.ThrowIfCancellationRequested();
        context.ResourceExamined();
        return Task.CompletedTask;
    }

    private Task AnalyzeAsync(AnalyzerContext context, CancellationToken cancellationToken)
    {
        Before?.Invoke(context);
        if (Throw is not null)
        {
            throw Throw;
        }

        cancellationToken.ThrowIfCancellationRequested();
        context.ResourceExamined();
        foreach (var asset in Assets)
        {
            context.Report(asset);
        }

        foreach (var skipped in Skipped)
        {
            context.Report(skipped);
        }

        return Task.CompletedTask;
    }
}

/// <summary>Builds a scope with the values a test wants.</summary>
internal sealed class ScanScopeBuilder(string provider, string kind, string id, string? displayName)
{
    public ScanScope Build() => new() { ProviderName = provider, Kind = kind, Id = id, DisplayName = displayName };
}

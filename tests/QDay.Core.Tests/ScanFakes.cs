// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Runtime.CompilerServices;

using QDay.Core.Algorithms;
using QDay.Core.Model;
using QDay.Core.Scanning;

namespace QDay.Core.Tests;

/// <summary>Tests that run a scan emit on the shared static meter and activity source, so they run one at a time.</summary>
[CollectionDefinition(Name)]
public sealed class ScanEngineSerial
{
    public const string Name = "ScanEngine";
}

internal sealed class FakeAnalyzer(
    string id,
    IReadOnlyList<string> scopeKinds,
    Func<AnalyzerContext, CancellationToken, Task>? body = null,
    IReadOnlyList<PermissionRequirement>? permissions = null) : CryptoAnalyzer
{
    public override AnalyzerDescriptor Descriptor { get; } = new()
    {
        Id = id,
        DisplayName = id,
        ResourceTypes = ["fake/type"],
        ScopeKinds = scopeKinds,
        Permissions = permissions ?? [],
    };

    public override Task AnalyzeAsync(AnalyzerContext context, CancellationToken cancellationToken) =>
        body?.Invoke(context, cancellationToken) ?? Task.CompletedTask;
}

internal sealed class FakeProvider : ScanProvider
{
    private readonly string _name;
    private readonly Func<ScopeResolutionContext, CancellationToken, IAsyncEnumerable<ScanScope>> _resolver;
    private readonly IReadOnlyList<PermissionRequirement>? _permissions;

    public FakeProvider(
        string name,
        IReadOnlyList<CryptoAnalyzer> analyzers,
        IReadOnlyList<ScanScope> scopes,
        IReadOnlyList<PermissionRequirement>? permissions = null)
        : this(name, analyzers, (_, ct) => ToAsync(scopes, ct), permissions)
    {
    }

    public FakeProvider(
        string name,
        IReadOnlyList<CryptoAnalyzer> analyzers,
        Func<ScopeResolutionContext, CancellationToken, IAsyncEnumerable<ScanScope>> resolver,
        IReadOnlyList<PermissionRequirement>? permissions = null)
    {
        _name = name;
        Analyzers = analyzers;
        _resolver = resolver;
        _permissions = permissions;
    }

    public override string Id => "fake";

    public override string Name => _name;

    public override IReadOnlyList<CryptoAnalyzer> Analyzers { get; }

    public override IAsyncEnumerable<ScanScope> ResolveScopesAsync(ScopeResolutionContext context, CancellationToken cancellationToken) =>
        _resolver(context, cancellationToken);

    public override IReadOnlyList<PermissionRequirement> DescribePermissions() => _permissions ?? base.DescribePermissions();

    public static async IAsyncEnumerable<ScanScope> ToAsync(IEnumerable<ScanScope> scopes, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        foreach (var scope in scopes)
        {
            await Task.Yield();
            cancellationToken.ThrowIfCancellationRequested();
            yield return scope;
        }
    }

    /// <summary>Yields the scopes, then throws.</summary>
    public static async IAsyncEnumerable<ScanScope> ThenThrow(IEnumerable<ScanScope> scopes, Exception exception, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        await foreach (var scope in ToAsync(scopes, cancellationToken))
        {
            yield return scope;
        }

        throw exception;
    }
}

internal static class Fakes
{
    public static ScanScope Scope(string provider, string kind, string id) =>
        new() { ProviderName = provider, Kind = kind, Id = id };

    /// <summary>A key asset with one RSA-2048 public key: one QDAY2001 finding scored 50 with the default weights.</summary>
    public static CryptoAsset Asset(string id, string provider = "fake", string name = "asset") =>
        new()
        {
            Id = id,
            Kind = CryptoAssetKind.Key,
            Name = name,
            Location = new AssetLocation { ProviderId = provider, ResourceId = id, ResourceType = "fake/key" },
            Algorithms = [new AlgorithmUse { Algorithm = AlgorithmCatalog.Rsa(2048), Role = AlgorithmRole.PublicKey }],
        };

    public static CryptoAsset Asset(string id, AlgorithmUse use) =>
        Asset(id) with { Algorithms = [use] };

    public static SkippedResource Skipped(string provider, string id, SkipReason reason = SkipReason.Forbidden) =>
        new() { ProviderName = provider, ResourceId = id, ResourceType = "fake/type", Reason = reason };

    public static PermissionRequirement Permission(string action) =>
        new() { ProviderId = "fake", Action = action, Plane = PermissionPlane.Management, Scope = "everywhere" };

    public static Task Examine(AnalyzerContext context, params CryptoAsset[] assets)
    {
        context.ResourceExamined();
        foreach (var asset in assets)
        {
            context.Report(asset);
        }

        return Task.CompletedTask;
    }

    public static FakeAnalyzer Analyzer(string id, string kind, Func<AnalyzerContext, CancellationToken, Task>? body = null) =>
        new(id, [kind], body);

    /// <summary>A provider with one scope of kind "vault" and one analyzer.</summary>
    public static FakeProvider Provider(string name, Func<AnalyzerContext, CancellationToken, Task>? body = null, string scopeId = "v1") =>
        new(name, [Analyzer(name + ".analyzer", "vault", body)], [Scope(name, "vault", scopeId)]);

    public static Task<ScanResult> Run(params ScanProvider[] providers) =>
        new ScanEngine(providers).RunAsync(cancellationToken: TestContext.Current.CancellationToken);
}

internal sealed class ListProgress : IProgress<ScanProgress>
{
    public List<ScanProgress> Reports { get; } = [];

    public void Report(ScanProgress value) => Reports.Add(value);
}

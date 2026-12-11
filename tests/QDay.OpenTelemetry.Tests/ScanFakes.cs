// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Runtime.CompilerServices;

using QDay.Core.Algorithms;
using QDay.Core.Model;
using QDay.Core.Scanning;

namespace QDay.OpenTelemetry.Tests;

/// <summary>An analyzer that examines one resource and reports a known number of assets.</summary>
internal sealed class FakeAnalyzer(string providerName, int assetCount) : CryptoAnalyzer
{
    public override AnalyzerDescriptor Descriptor { get; } = new()
    {
        Id = providerName + ".analyzer",
        DisplayName = providerName,
        ResourceTypes = ["fake/type"],
        ScopeKinds = [FakeProvider.ScopeKind],
    };

    public override Task AnalyzeAsync(AnalyzerContext context, CancellationToken cancellationToken)
    {
        context.ResourceExamined();
        for (var i = 0; i < assetCount; i++)
        {
            // Two kinds, so that the counter has more than one point for the provider. The IDs are unique, because the engine drops duplicates.
            context.Report(new CryptoAsset
            {
                Id = $"{providerName}/asset-{i}",
                Kind = i % 2 == 0 ? CryptoAssetKind.Key : CryptoAssetKind.Certificate,
                Name = $"asset-{i}",
                Location = new AssetLocation { ProviderId = "fake", ResourceId = $"{providerName}/asset-{i}", ResourceType = "fake/key" },
                Algorithms = [new AlgorithmUse { Algorithm = AlgorithmCatalog.Rsa(2048), Role = AlgorithmRole.PublicKey }],
            });
        }

        return Task.CompletedTask;
    }
}

/// <summary>A provider with one scope and one analyzer. Its name is the test's own, so that its counter points can be told apart.</summary>
internal sealed class FakeProvider(string name, int assetCount) : ScanProvider
{
    public const string ScopeKind = "vault";

    public override string Id => "fake";

    public override string Name => name;

    public override IReadOnlyList<CryptoAnalyzer> Analyzers { get; } = [new FakeAnalyzer(name, assetCount)];

    public override async IAsyncEnumerable<ScanScope> ResolveScopesAsync(ScopeResolutionContext context, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        await Task.Yield();
        yield return new ScanScope { ProviderName = name, Kind = ScopeKind, Id = "scope-1" };
    }
}

internal static class Scans
{
    /// <summary>
    /// Runs a real scan of a fake provider inside a root activity of the caller's own, and returns the trace ID of that root.
    /// Every activity of the scan has that trace ID, and nothing else in the process has it.
    /// </summary>
    public static async Task<string> RunAsync(string providerName, int assetCount, CancellationToken cancellationToken)
    {
        // The recorded flag: the default sampler of an OpenTelemetry tracer provider follows the parent's decision.
        var root = new Activity("qday.tests.root") { ActivityTraceFlags = ActivityTraceFlags.Recorded };
        root.SetIdFormat(ActivityIdFormat.W3C);
        root.Start();
        try
        {
            var engine = new ScanEngine([new FakeProvider(providerName, assetCount)]);
            await engine.RunAsync(cancellationToken: cancellationToken);
            return root.TraceId.ToHexString();
        }
        finally
        {
            root.Stop();
            root.Dispose();
        }
    }
}

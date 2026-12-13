// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using global::Azure;

using QDay.Azure.Internal;
using QDay.Azure.Internal.Tls;
using QDay.Core.Model;
using QDay.Core.Scanning;

namespace QDay.Azure.Tests;

public class TlsKeyExchangeAnalyzerTests
{
    private const string Subscription = "00000000-0000-0000-0000-00000000000a";
    private const string ScopeId = "/subscriptions/" + Subscription;

    private static ScanScope Scope(string kind = "subscription", string id = ScopeId) => new() { ProviderName = "test-provider", Kind = kind, Id = id };

    private static TlsHostRecord Resource(string name, params string[] hosts) => new()
    {
        Id = ScopeId + "/resourceGroups/example-group/providers/Microsoft.Web/sites/" + name,
        SubscriptionId = Subscription,
        Hosts = hosts,
    };

    private static TlsProbeResult Retry(ushort group) => new() { Kind = TlsProbeKind.HelloRetryRequest, Version = 0x0304, Group = group };

    // The probe of a test: what each host answers to each offer.
    private sealed class Probes(Func<string, TlsOffer, TlsProbeResult> answer, bool slow = false)
    {
        private readonly List<(string Host, TlsOffer Offer)> _calls = [];
        private int _running;

        public int MostAtOnce { get; private set; }

        public IReadOnlyList<(string Host, TlsOffer Offer)> Calls
        {
            get
            {
                lock (_calls)
                {
                    return [.. _calls];
                }
            }
        }

        public async Task<TlsProbeResult> RunAsync(string host, TlsOffer offer, CancellationToken cancellationToken)
        {
            lock (_calls)
            {
                _calls.Add((host, offer));
                MostAtOnce = Math.Max(MostAtOnce, ++_running);
            }

            if (slow)
            {
                await Task.Delay(1, cancellationToken);
            }
            else
            {
                await Task.Yield();
            }

            lock (_calls)
            {
                _running--;
            }

            return answer(host, offer);
        }
    }

    private static TlsKeyExchangeAnalyzer Analyzer(Probes probes, TlsHostDiscovery discovery) =>
        new("test-provider", (_, _, source, _) => Task.FromResult(source == TlsHostSource.Sites ? discovery : Found(false)), probes.RunAsync, []);

    // The query of one kind of resource fails with a service error; the other gives the resources.
    private static TlsKeyExchangeAnalyzer AnalyzerFailing(Probes probes, TlsHostSource failing, TlsHostDiscovery other) =>
        new(
            "test-provider",
            (_, _, source, _) => source == failing ? Task.FromException<TlsHostDiscovery>(new RequestFailedException(503, "unavailable", "ServiceUnavailable", null)) : Task.FromResult(other),
            probes.RunAsync,
            []);

    private static TlsHostDiscovery Found(bool truncated, params TlsHostRecord[] resources) => new() { Resources = resources, Truncated = truncated };

    private static async Task<AnalyzerContext> RunAsync(TlsKeyExchangeAnalyzer analyzer, ScanScope? scope = null)
    {
        var context = new AnalyzerContext(scope ?? Scope());
        await analyzer.AnalyzeAsync(context, TestContext.Current.CancellationToken);
        return context;
    }

    [Fact]
    public void The_descriptor_names_the_analyzer_and_its_scope()
    {
        var descriptor = Analyzer(new Probes((_, _) => Retry(TlsGroups.X25519)), Found(false)).Descriptor;

        Assert.Equal(("azure.tls.keyexchange", "TLS key exchange"), (descriptor.Id, descriptor.DisplayName));
        Assert.Equal(["subscription"], descriptor.ScopeKinds);
    }

    [Fact]
    public async Task Each_host_is_probed_with_the_hybrid_only_offer_and_then_with_the_full_offer_and_gives_one_asset()
    {
        var probes = new Probes((_, offer) => Retry(offer == TlsOffer.PostQuantumOnly ? TlsGroups.X25519MlKem768 : TlsGroups.X25519));

        var context = await RunAsync(Analyzer(probes, Found(false, Resource("site-b", "b.example.net"), Resource("site-a", "a.example.net"))));

        Assert.Equal(["tls://a.example.net:443", "tls://b.example.net:443"], context.Assets.Select(asset => asset.Id));
        Assert.Empty(context.Skipped);
        Assert.Equal(2, context.ResourcesExamined);
        Assert.Equal(
            [("a.example.net", TlsOffer.PostQuantumOnly), ("a.example.net", TlsOffer.PostQuantumFirst), ("b.example.net", TlsOffer.PostQuantumOnly), ("b.example.net", TlsOffer.PostQuantumFirst)],
            probes.Calls.OrderBy(call => call.Host, StringComparer.Ordinal).ThenBy(call => call.Offer));
        Assert.All(context.Assets, asset => Assert.Equal(ScopeId, asset.Location.ScopeId));
    }

    [Fact]
    public async Task A_host_that_two_resources_serve_is_probed_once_and_belongs_to_the_first_by_id()
    {
        var probes = new Probes((_, _) => Retry(TlsGroups.X25519));

        var context = await RunAsync(Analyzer(probes, Found(false, Resource("site-b", "shared.example.net"), Resource("site-a", "shared.example.net"))));

        var asset = Assert.Single(context.Assets);
        Assert.EndsWith("/sites/site-a", asset.Location.ParentResourceId, StringComparison.Ordinal);
        Assert.Equal(2, probes.Calls.Count);
    }

    [Fact]
    public async Task A_host_that_does_not_answer_is_skipped_and_asked_once_and_the_other_hosts_are_still_read()
    {
        var probes = new Probes((host, _) => host == "down.example.net" ? TlsProbeResult.Of(TlsProbeKind.Timeout) : Retry(TlsGroups.X25519));

        var context = await RunAsync(Analyzer(probes, Found(false, Resource("site", "down.example.net", "up.example.net"))));

        Assert.Equal("tls://up.example.net:443", Assert.Single(context.Assets).Id);
        var skipped = Assert.Single(context.Skipped);
        Assert.Equal(("tls://down.example.net:443", "tls/endpoint", SkipReason.Unreachable, "TlsTimeout"), (skipped.ResourceId, skipped.ResourceType, skipped.Reason, skipped.ErrorCode));
        Assert.Single(probes.Calls, call => call.Host == "down.example.net");
    }

    [Fact]
    public async Task A_host_that_answers_with_an_alert_is_still_asked_with_the_full_offer()
    {
        var probes = new Probes((_, offer) => offer == TlsOffer.PostQuantumOnly ? new TlsProbeResult { Kind = TlsProbeKind.Alert, AlertDescription = 40 } : Retry(TlsGroups.X25519));

        var context = await RunAsync(Analyzer(probes, Found(false, Resource("site", "a.example.net"))));

        var asset = Assert.Single(context.Assets);
        Assert.Equal("alert:40", asset.Properties["azure.tls.resultPqOnlyOffer"]);
        Assert.Equal("no", asset.Properties["azure.tls.pqGroupSupported"]);
    }

    [Fact]
    public async Task A_truncated_list_is_reported_and_the_rows_that_came_are_read()
    {
        var context = await RunAsync(Analyzer(new Probes((_, _) => Retry(TlsGroups.X25519)), Found(true, Resource("site", "a.example.net"))));

        Assert.Single(context.Assets);
        var skipped = Assert.Single(context.Skipped);
        Assert.Equal((ScopeId, "Microsoft.Web/sites", SkipReason.Error, "ResultTruncated"), (skipped.ResourceId, skipped.ResourceType, skipped.Reason, skipped.ErrorCode));
    }

    [Theory]
    [InlineData(0, "Microsoft.Web/sites")]
    [InlineData(1, "Microsoft.Cdn/profiles/afdendpoints")]
    public async Task A_query_that_fails_is_skipped_under_its_own_resource_type_and_the_other_kind_is_still_probed(int failing, string resourceType)
    {
        var probes = new Probes((_, _) => Retry(TlsGroups.X25519));
        var other = Found(false, Resource("site", "a.example.net"));

        var context = await RunAsync(AnalyzerFailing(probes, (TlsHostSource)failing, other));

        Assert.Equal("tls://a.example.net:443", Assert.Single(context.Assets).Id);
        var skipped = Assert.Single(context.Skipped);
        Assert.Equal((ScopeId, resourceType), (skipped.ResourceId, skipped.ResourceType));
    }

    [Fact]
    public async Task A_scope_with_more_than_1000_hosts_probes_the_first_1000_in_order_and_says_so()
    {
        var hosts = Enumerable.Range(0, TlsKeyExchangeAnalyzer.MaxHostsPerScope + 1).Select(i => $"h{i:D4}.example.net").ToArray();
        var probes = new Probes((_, _) => Retry(TlsGroups.X25519));

        var context = await RunAsync(Analyzer(probes, Found(false, Resource("site", hosts))));

        Assert.Equal(TlsKeyExchangeAnalyzer.MaxHostsPerScope, context.Assets.Count);
        Assert.DoesNotContain(probes.Calls, call => call.Host == hosts[^1]);
        Assert.Equal("TooManyHosts", Assert.Single(context.Skipped).ErrorCode);
    }

    [Fact]
    public async Task At_most_four_hosts_are_probed_at_the_same_time()
    {
        var probes = new Probes((_, _) => Retry(TlsGroups.X25519), slow: true);
        var hosts = Enumerable.Range(0, 40).Select(i => $"h{i:D2}.example.net").ToArray();

        await RunAsync(Analyzer(probes, Found(false, Resource("site", hosts))));

        Assert.InRange(probes.MostAtOnce, 2, TlsKeyExchangeAnalyzer.MaxConcurrentHosts);
    }

    [Fact]
    public async Task A_failure_to_list_the_hosts_is_a_skipped_scope_and_nothing_is_probed()
    {
        var probes = new Probes((_, _) => Retry(TlsGroups.X25519));
        var analyzer = new TlsKeyExchangeAnalyzer("test-provider", (_, _, _, _) => throw new HttpRequestException("down"), probes.RunAsync, []);

        var context = await RunAsync(analyzer);

        Assert.Empty(context.Assets);
        Assert.Equal(["Microsoft.Web/sites", "Microsoft.Cdn/profiles/afdendpoints"], context.Skipped.Select(skipped => skipped.ResourceType));
        Assert.All(context.Skipped, skipped => Assert.Equal(ScopeId, skipped.ResourceId));
        Assert.Empty(probes.Calls);
    }

    [Fact]
    public async Task A_caller_that_cancelled_gets_the_cancellation_and_nothing_is_reported()
    {
        using var source = new CancellationTokenSource();
        var probes = new Probes((_, _) => Retry(TlsGroups.X25519));
        var analyzer = Analyzer(probes, Found(false, Resource("site", "a.example.net")));
        var context = new AnalyzerContext(Scope());
        await source.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => analyzer.AnalyzeAsync(context, source.Token));

        Assert.Empty(context.Assets);
        Assert.Empty(probes.Calls);
    }

    [Fact]
    public async Task A_scope_that_is_not_a_subscription_is_refused()
    {
        var analyzer = Analyzer(new Probes((_, _) => Retry(TlsGroups.X25519)), Found(false));

        await Assert.ThrowsAsync<ArgumentException>(() => RunAsync(analyzer, Scope("vault", "https://kv-example.vault.azure.net")));
    }

    [Fact]
    public void The_provider_has_the_analyzer_only_when_the_option_is_on_and_so_nothing_is_probed_by_default()
    {
        var off = new AzureScanProvider(new AzureScanOptions { Credential = new FakeCredential() });
        var on = new AzureScanProvider(new AzureScanOptions { Credential = new FakeCredential(), ProbeTls = true });

        Assert.False(new AzureScanOptions().ProbeTls);
        Assert.DoesNotContain(off.Analyzers, analyzer => analyzer.Descriptor.Id == TlsKeyExchangeAnalyzer.Id);
        Assert.DoesNotContain(off.DescribePermissions(), permission => permission.AnalyzerId == TlsKeyExchangeAnalyzer.Id);
        Assert.Equal(TlsKeyExchangeAnalyzer.Id, on.Analyzers[^1].Descriptor.Id);
        Assert.Equal(["Microsoft.Web/sites/read", "Microsoft.Cdn/profiles/afdendpoints/read"], on.DescribePermissions().Where(permission => permission.AnalyzerId == TlsKeyExchangeAnalyzer.Id).Select(permission => permission.Action));
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net;

using Azure;

using Microsoft.Extensions.Logging;

using QDay.Azure.Internal;
using QDay.Core.Model;
using QDay.Core.Scanning;

using static QDay.Azure.Tests.EngineTestHelpers;

namespace QDay.Azure.Tests;

/// <summary>
/// Section 11.4 and 19.4 and 19.8: the Key Vault certificate analyzer. Which vaults it reads, how many at once, in what order it reports, which exception surfaces
/// when several reads fail, and what a caller that cancelled gets. The vaults that these tests invent have hosts of their own: the Key Vault client remembers a challenge
/// for the whole process, and an override sees every request to a host that has no recorded challenge.
/// </summary>
public class KeyVaultCertificateAnalyzerTests
{
    private const int ThirtySeconds = 30;

    private static ScanScope SubscriptionScope(string? accountId = CertificateFixtures.TenantId) => new()
    {
        ProviderName = "azure",
        Kind = "subscription",
        Id = "/subscriptions/" + Subscription,
        AccountId = accountId,
    };

    private static ScanScope VaultScope(string host, string? accountId = CertificateFixtures.TenantId) => new()
    {
        ProviderName = "azure",
        Kind = "vault",
        Id = "https://" + host,
        DisplayName = host[..host.IndexOf('.', StringComparison.Ordinal)],
        AccountId = accountId,
    };

    private static async Task<AnalyzerContext> AnalyzeAsync(AzureScanProvider provider, ScanScope scope, CancellationToken cancellationToken)
    {
        var context = new AnalyzerContext(scope);
        await provider.Analyzers[0].AnalyzeAsync(context, cancellationToken);
        return context;
    }

    private static string HostOf(string name) => name + ".vault.azure.net";

    private static string UriOf(string name) => "https://" + HostOf(name) + "/";

    private static bool IsHost(RecordedRequest request, string name) => request.Url.IdnHost == HostOf(name);

    // The vault is refused with the given code: the reader skips it.
    private static HttpResponseMessage Refusal(string code = "ForbiddenByRbac") => CertificateFixtures.ServiceError(HttpStatusCode.Forbidden, code);

    private static void ReturnRows(AzureTestHarness harness, params string[] names) =>
        harness.Handler.Override(IsVaultQuery, _ => GraphAnswer([.. names.Select(name => VaultRow(name, UriOf(name)))]));

    private static AzureScanProvider ProviderWithLimit(AzureTestHarness harness, int limit, Action<AzureScanOptions>? more = null) =>
        harness.CreateProvider(configureOptions: options =>
        {
            options.MaxConcurrentVaults = limit;
            more?.Invoke(options);
        });

    [Fact]
    public async Task A_subscription_scope_reports_the_assets_of_the_vault_it_read_and_the_four_it_could_not()
    {
        using var harness = new AzureTestHarness();
        var provider = harness.CreateProvider();

        var context = await AnalyzeAsync(provider, SubscriptionScope(), TestContext.Current.CancellationToken);

        Assert.Equal(12, context.Assets.Count);
        Assert.Equal(1, context.ResourcesExamined);
        Assert.Equal(4, context.Skipped.Count);
        Assert.Equal(["kv-qday-firewall", "kv-qday-private", "kv-qday-policy", "kv-qday-rbac"], context.Skipped.Select(skipped => skipped.ResourceId[(skipped.ResourceId.LastIndexOf('/') + 1)..]));
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task The_assets_of_a_subscription_scope_carry_the_scope_the_row_and_the_vault()
    {
        using var harness = new AzureTestHarness();
        var provider = harness.CreateProvider();

        var context = await AnalyzeAsync(provider, SubscriptionScope(), TestContext.Current.CancellationToken);

        Assert.All(context.Assets, asset =>
        {
            Assert.Equal("/subscriptions/" + Subscription, asset.Location.ScopeId);
            Assert.Equal(CertificateFixtures.MainArmId, asset.Location.ParentResourceId);
            Assert.Equal("westus", asset.Location.Region);
            Assert.Equal(CertificateFixtures.TenantId, asset.Location.AccountId);
            Assert.Equal("azure", asset.Location.ProviderId);
        });
    }

    [Fact]
    public async Task The_tenant_of_the_row_wins_and_the_tenant_of_the_scope_is_the_fallback()
    {
        using var harness = new AzureTestHarness();
        const string Other = "44444444-4444-4444-4444-444444444444";
        harness.Handler.Override(
            IsVaultQuery,
            _ => GraphAnswer(
            [
                VaultRow("kv-qday-main", UriOf("kv-qday-main")).Replace(CertificateFixtures.TenantId, Other, StringComparison.Ordinal),
            ]));
        var provider = harness.CreateProvider();
        var withRowTenant = await AnalyzeAsync(provider, SubscriptionScope(accountId: "00000000-0000-0000-0000-000000000005"), TestContext.Current.CancellationToken);
        Assert.All(withRowTenant.Assets, asset => Assert.Equal(Other, asset.Location.AccountId));

        using var second = new AzureTestHarness();
        second.Handler.Override(IsVaultQuery, _ => GraphAnswer([VaultRow("kv-qday-main", UriOf("kv-qday-main")).Replace("\"tenantId\":\"" + CertificateFixtures.TenantId + "\",", string.Empty, StringComparison.Ordinal)]));
        var withoutRowTenant = await AnalyzeAsync(second.CreateProvider(), SubscriptionScope(accountId: "00000000-0000-0000-0000-000000000005"), TestContext.Current.CancellationToken);
        Assert.All(withoutRowTenant.Assets, asset => Assert.Equal("00000000-0000-0000-0000-000000000005", asset.Location.AccountId));
        Assert.Equal(12, withoutRowTenant.Assets.Count);
    }

    [Fact]
    public async Task A_vault_scope_reads_the_one_vault_with_the_scope_and_the_tenant_of_the_scope()
    {
        using var harness = new AzureTestHarness();
        var provider = harness.CreateProvider();

        var context = await AnalyzeAsync(provider, VaultScope(CertificateFixtures.MainHost), TestContext.Current.CancellationToken);

        Assert.Equal(12, context.Assets.Count);
        Assert.Equal(1, context.ResourcesExamined);
        Assert.Empty(context.Skipped);
        Assert.All(context.Assets, asset =>
        {
            Assert.Equal("https://kv-qday-main.vault.azure.net", asset.Location.ScopeId);
            Assert.Equal("https://kv-qday-main.vault.azure.net", asset.Location.ParentResourceId);
            Assert.Equal(CertificateFixtures.TenantId, asset.Location.AccountId);
        });
        Assert.DoesNotContain(harness.Handler.Requests, IsManagementHost);
    }

    [Theory]
    [InlineData("subscription", "/subscriptions/not-a-guid")]
    [InlineData("subscription", "/resourceGroups/x")]
    [InlineData("subscription", "")]
    [InlineData("vault", "https://evil.example")]
    [InlineData("vault", "https://kv-qday-main.vault.azure.net/certificates")]
    [InlineData("vault", "not a uri")]
    [InlineData("account", "/accounts/1")]
    public async Task A_scope_that_the_provider_did_not_make_throws_an_argument_exception_and_sends_nothing(string kind, string id)
    {
        using var harness = new AzureTestHarness();
        var provider = harness.CreateProvider();

        await Assert.ThrowsAsync<ArgumentException>(() => AnalyzeAsync(provider, new ScanScope { ProviderName = "azure", Kind = kind, Id = id }, TestContext.Current.CancellationToken));

        Assert.Empty(harness.Handler.Requests);
    }

    // 11.4: the vaults that have a scope of their own (a KeyVault target) are not read by the subscription scope, so that each vault is read once.
    [Fact]
    public async Task A_subscription_scope_does_not_read_a_vault_that_is_a_direct_target()
    {
        using var harness = new AzureTestHarness();
        var provider = harness.CreateProvider(configureOptions: options =>
        {
            options.Targets.Add(AzureScanTarget.Subscription(Subscription));
            options.Targets.Add(AzureScanTarget.KeyVault(CertificateFixtures.MainVaultUri));
        });

        var context = await AnalyzeAsync(provider, SubscriptionScope(), TestContext.Current.CancellationToken);

        Assert.Empty(context.Assets);
        Assert.Equal(0, context.ResourcesExamined);
        Assert.Equal(4, context.Skipped.Count);
        Assert.DoesNotContain(harness.Handler.Requests, request => IsHost(request, "kv-qday-main"));
    }

    [Fact]
    public async Task A_row_without_a_vault_uri_is_reported_in_its_place_and_never_contacted()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(
            IsVaultQuery,
            _ => GraphAnswer([VaultRow("kv-qday-a-nouri", null), VaultRow("kv-qday-a-refused", UriOf("kv-qday-a-refused"))]));
        harness.Handler.Override(request => IsHost(request, "kv-qday-a-refused"), _ => Refusal());
        var provider = harness.CreateProvider();

        var context = await AnalyzeAsync(provider, SubscriptionScope(), TestContext.Current.CancellationToken);

        Assert.Equal(["kv-qday-a-nouri", "kv-qday-a-refused"], context.Skipped.Select(skipped => skipped.ResourceId[(skipped.ResourceId.LastIndexOf('/') + 1)..]));
        Assert.Equal((SkipReason.Unsupported, "InvalidVaultUri"), (context.Skipped[0].Reason, context.Skipped[0].ErrorCode));
        Assert.DoesNotContain(harness.Handler.Requests, request => request.Url.IdnHost.Contains("nouri", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_truncated_discovery_is_reported_and_the_rows_that_came_are_read()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsVaultQuery, _ => GraphAnswer([VaultRow("kv-qday-main", UriOf("kv-qday-main"))], truncated: true));
        var provider = harness.CreateProvider();

        var context = await AnalyzeAsync(provider, SubscriptionScope(), TestContext.Current.CancellationToken);

        Assert.Equal(12, context.Assets.Count);
        Assert.Equal(1, context.ResourcesExamined);
        var skipped = Assert.Single(context.Skipped);
        Assert.Equal(("/subscriptions/" + Subscription, "Microsoft.KeyVault/vaults", SkipReason.Error, "ResultTruncated"), (skipped.ResourceId, skipped.ResourceType, skipped.Reason, skipped.ErrorCode));
    }

    [Fact]
    public async Task A_discovery_that_is_refused_reports_the_scope_as_skipped_and_returns()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsVaultQuery, _ => CertificateFixtures.ServiceError(HttpStatusCode.Forbidden, "AuthorizationFailed"));
        var provider = harness.CreateProvider();

        var context = await AnalyzeAsync(provider, SubscriptionScope(), TestContext.Current.CancellationToken);

        var skipped = Assert.Single(context.Skipped);
        Assert.Equal(("/subscriptions/" + Subscription, "Microsoft.KeyVault/vaults", SkipReason.Forbidden, "AuthorizationFailed"), (skipped.ResourceId, skipped.ResourceType, skipped.Reason, skipped.ErrorCode));
        Assert.Empty(context.Assets);
        Assert.Equal(0, context.ResourcesExamined);
    }

    [Fact]
    public async Task A_discovery_that_cannot_be_read_is_reported_as_unreadable_response()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsVaultQuery, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "<html>not json</html>"));
        var provider = harness.CreateProvider();

        var context = await AnalyzeAsync(provider, SubscriptionScope(), TestContext.Current.CancellationToken);

        var skipped = Assert.Single(context.Skipped);
        Assert.Equal((SkipReason.Error, "UnreadableResponse"), (skipped.Reason, skipped.ErrorCode));
    }

    // 19.4: the vaults of one scope are read with at most MaxConcurrentVaults at a time, and that many really are read at once.
    //
    // The handler holds every request until the test lets all of them go, and counts how many are in the handler at each arrival. The test waits until `limit` requests have arrived
    // (so that `limit` vaults really are read at once: with fewer workers this never happens and the net of thirty seconds turns the hang into a failure), and then gives a wrong
    // implementation every chance to show an extra worker before it lets the requests go: it queues work items to the thread pool, one after the other, after the workers were
    // queued, until an extra request has arrived or a large number of them have run. Without a clock this cannot prove that no further read starts for ever; it makes an
    // implementation with one worker too many (a worker for every vault, or one more than the limit) fail every time it is run, also when other tests keep the thread pool busy.
    [Theory]
    [InlineData(1, 3)]
    [InlineData(2, 5)]
    public async Task With_a_limit_never_more_vaults_are_read_at_once_than_the_limit_and_that_many_really_are(int limit, int vaults)
    {
        using var harness = new AzureTestHarness();
        var names = Enumerable.Range(1, vaults).Select(number => "kv-qday-conc" + limit + "-" + number).ToArray();
        ReturnRows(harness, names);
        var arrivals = 0;
        var inFlight = 0;
        var maxInFlight = 0;
        var limitReached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        harness.Handler.OverrideAsync(
            request => names.Any(name => IsHost(request, name)),
            async (_, token) =>
            {
                var now = Interlocked.Increment(ref inFlight);
                int seen;
                do
                {
                    seen = Volatile.Read(ref maxInFlight);
                }
                while (now > seen && Interlocked.CompareExchange(ref maxInFlight, now, seen) != seen);

                try
                {
                    if (Interlocked.Increment(ref arrivals) == limit)
                    {
                        limitReached.TrySetResult();
                    }

                    await release.Task.WaitAsync(TimeSpan.FromSeconds(ThirtySeconds), token).ConfigureAwait(false);
                    return Refusal();
                }
                finally
                {
                    Interlocked.Decrement(ref inFlight);
                }
            });
        var provider = ProviderWithLimit(harness, limit);

        var analysis = AnalyzeAsync(provider, SubscriptionScope(), TestContext.Current.CancellationToken);
        await limitReached.Task.WaitAsync(TimeSpan.FromSeconds(ThirtySeconds), TestContext.Current.CancellationToken);
        for (var round = 0; round < 20000 && Volatile.Read(ref arrivals) <= limit; round++)
        {
            await Task.Run(static () => { }, TestContext.Current.CancellationToken);
        }

        var arrivedBeforeTheRelease = Volatile.Read(ref arrivals);
        var mostBeforeTheRelease = Volatile.Read(ref maxInFlight);
        release.SetResult();
        var context = await analysis;

        Assert.Equal(limit, arrivedBeforeTheRelease);
        Assert.Equal(limit, mostBeforeTheRelease);
        Assert.Equal(vaults, context.Skipped.Count);
        Assert.Equal(limit, Volatile.Read(ref maxInFlight));
    }

    // 11.4 and 19.4: the results are reported in vault order after all reads have ended, not in the order the reads ended. With a limit of two, the first vault is held while
    // the second is read and ends, and the third is read by the same worker straight after it: so the request for the third vault proves that the second has ended, and it is
    // the one that lets the first go. In the order the reads ended, the second vault would be reported first.
    [Fact]
    public async Task Results_are_reported_in_vault_order_and_not_in_the_order_the_reads_ended()
    {
        using var harness = new AzureTestHarness();
        ReturnRows(harness, "kv-qday-order-a", "kv-qday-order-b", "kv-qday-order-c");
        using var secondEnded = new ManualResetEventSlim();
        harness.Handler.Override(
            request => IsHost(request, "kv-qday-order-a"),
            _ =>
            {
                Assert.True(secondEnded.Wait(TimeSpan.FromSeconds(ThirtySeconds)), "The second vault did not end.");
                return Refusal("ForbiddenByRbac");
            });
        harness.Handler.Override(request => IsHost(request, "kv-qday-order-b"), _ => Refusal("AccessDenied"));
        harness.Handler.Override(
            request => IsHost(request, "kv-qday-order-c"),
            _ =>
            {
                // The worker that read the second vault asks for the third one only after the second has ended.
                secondEnded.Set();
                return Refusal("ForbiddenByConnection");
            });
        var provider = ProviderWithLimit(harness, 2);

        var context = await AnalyzeAsync(provider, SubscriptionScope(), TestContext.Current.CancellationToken);

        Assert.Equal(["ForbiddenByRbac", "AccessDenied", "ForbiddenByConnection"], context.Skipped.Select(skipped => skipped.ErrorCode));
    }

    [Fact]
    public async Task A_vault_that_was_skipped_is_not_counted_as_examined_and_one_that_was_read_is()
    {
        using var harness = new AzureTestHarness();
        ReturnRows(harness, "kv-qday-count-refused");
        harness.Handler.Override(request => IsHost(request, "kv-qday-count-refused"), _ => Refusal());
        var provider = harness.CreateProvider();

        var refused = await AnalyzeAsync(provider, SubscriptionScope(), TestContext.Current.CancellationToken);
        Assert.Equal(0, refused.ResourcesExamined);
        Assert.Single(refused.Skipped);

        using var second = new AzureTestHarness();
        second.Handler.Override(IsVaultQuery, _ => GraphAnswer([VaultRow("kv-qday-main", UriOf("kv-qday-main"))]));
        var read = await AnalyzeAsync(second.CreateProvider(), SubscriptionScope(), TestContext.Current.CancellationToken);
        Assert.Equal(1, read.ResourcesExamined);
        Assert.Empty(read.Skipped);
    }

    // The order matters in these two tests: with a limit of one the vaults are read one after the other, so which of the two failures ended first is decided by the order of the rows.
    // The refusal of the guard comes from a paging link to another host; the other failure is an exception that nothing maps (a bug), which the reader lets through.

    private static void HostileAndBug(AzureTestHarness harness, string hostile, string bug)
    {
        harness.Handler.Override(
            request => IsHost(request, hostile),
            _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{\"value\":[],\"nextLink\":\"https://evil.example/certificates?api-version=2026-04-01\"}"));
        harness.Handler.Override(request => IsHost(request, bug), _ => throw new NotSupportedException("A bug."));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Of_two_failures_that_one_that_is_a_refusal_of_the_guard_surfaces_whichever_ended_first(bool hostileFirst)
    {
        using var harness = new AzureTestHarness();
        string[] names = hostileFirst ? ["kv-qday-hostile-1", "kv-qday-bug-1"] : ["kv-qday-bug-2", "kv-qday-hostile-2"];
        ReturnRows(harness, names);
        HostileAndBug(harness, names.Single(name => name.Contains("hostile", StringComparison.Ordinal)), names.Single(name => name.Contains("bug", StringComparison.Ordinal)));
        var provider = ProviderWithLimit(harness, 1);

        await Assert.ThrowsAsync<ReadOnlyGuardException>(() => AnalyzeAsync(provider, SubscriptionScope(), TestContext.Current.CancellationToken));

        Assert.DoesNotContain(harness.Handler.Requests, request => request.Url.IdnHost == "evil.example");

        // When the refusal comes first, the vault that has not been started is not read; when the bug comes first, the next vault is still read, and that is the refusal.
        if (hostileFirst)
        {
            Assert.DoesNotContain(harness.Handler.Requests, request => IsHost(request, "kv-qday-bug-1"));
        }
        else
        {
            Assert.Contains(harness.Handler.Requests, request => IsHost(request, "kv-qday-hostile-2"));
        }
    }

    [Fact]
    public async Task Of_a_refusal_of_the_guard_and_a_bug_that_are_read_at_the_same_time_the_refusal_surfaces()
    {
        using var harness = new AzureTestHarness();
        ReturnRows(harness, "kv-qday-hostile-3", "kv-qday-bug-3");
        HostileAndBug(harness, "kv-qday-hostile-3", "kv-qday-bug-3");
        var provider = ProviderWithLimit(harness, 2);

        await Assert.ThrowsAsync<ReadOnlyGuardException>(() => AnalyzeAsync(provider, SubscriptionScope(), TestContext.Current.CancellationToken));
    }

    // A refusal of the guard and an ordinary refusal of the service (which is a skipped vault, not an exception).
    [Fact]
    public async Task A_refusal_of_the_guard_next_to_a_vault_that_the_service_refused_throws_the_refusal_of_the_guard()
    {
        using var harness = new AzureTestHarness();
        ReturnRows(harness, "kv-qday-ordinary-4", "kv-qday-hostile-4");
        harness.Handler.Override(request => IsHost(request, "kv-qday-ordinary-4"), _ => Refusal());
        harness.Handler.Override(
            request => IsHost(request, "kv-qday-hostile-4"),
            _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{\"value\":[],\"nextLink\":\"https://evil.example/certificates?api-version=2026-04-01\"}"));
        var provider = ProviderWithLimit(harness, 2);
        var context = new AnalyzerContext(SubscriptionScope());

        await Assert.ThrowsAsync<ReadOnlyGuardException>(() => provider.Analyzers[0].AnalyzeAsync(context, TestContext.Current.CancellationToken));

        // Nothing is reported when the analysis throws.
        Assert.Empty(context.Skipped);
        Assert.Empty(context.Assets);
    }

    [Fact]
    public async Task After_the_first_refusal_of_the_guard_the_vaults_that_have_not_started_are_not_read()
    {
        using var harness = new AzureTestHarness();
        ReturnRows(harness, "kv-qday-stop-1", "kv-qday-stop-2", "kv-qday-stop-3");
        harness.Handler.Override(
            request => IsHost(request, "kv-qday-stop-1"),
            _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{\"value\":[],\"nextLink\":\"https://evil.example/certificates?api-version=2026-04-01\"}"));
        harness.Handler.Override(request => IsHost(request, "kv-qday-stop-2") || IsHost(request, "kv-qday-stop-3"), _ => Refusal());
        var provider = ProviderWithLimit(harness, 1);

        await Assert.ThrowsAsync<ReadOnlyGuardException>(() => AnalyzeAsync(provider, SubscriptionScope(), TestContext.Current.CancellationToken));

        Assert.DoesNotContain(harness.Handler.Requests, request => IsHost(request, "kv-qday-stop-2") || IsHost(request, "kv-qday-stop-3"));
    }

    // 19.6: a refusal of the guard that something wrapped is thrown as the refusal itself.
    [Theory]
    [InlineData("request failed")]
    [InlineData("two levels")]
    [InlineData("aggregate in an invalid operation")]
    public async Task A_wrapped_refusal_of_the_guard_in_a_vault_read_is_thrown_as_the_refusal_itself(string wrapper)
    {
        using var harness = new AzureTestHarness();
        ReturnRows(harness, "kv-qday-wrapped-1");
        var refusal = new ReadOnlyGuardException("refused");
        harness.Handler.Override(
            request => IsHost(request, "kv-qday-wrapped-1"),
            _ => throw (wrapper switch
            {
                "request failed" => new RequestFailedException(0, "The request failed.", null, refusal),
                "two levels" => new InvalidOperationException("outer", new RequestFailedException(0, "The request failed.", null, refusal)),
                _ => new InvalidOperationException("outer", new AggregateException(new IOException("first"), refusal)),
            }));
        var provider = harness.CreateProvider();

        var thrown = await Assert.ThrowsAsync<ReadOnlyGuardException>(() => AnalyzeAsync(provider, SubscriptionScope(), TestContext.Current.CancellationToken));

        Assert.Same(refusal, thrown);
    }

    [Theory]
    [InlineData("request failed")]
    [InlineData("two levels")]
    [InlineData("aggregate in an invalid operation")]
    public async Task A_wrapped_refusal_of_the_guard_in_the_discovery_is_thrown_as_the_refusal_itself(string wrapper)
    {
        using var harness = new AzureTestHarness();
        var refusal = new ReadOnlyGuardException("refused");
        harness.Handler.Override(
            IsVaultQuery,
            _ => throw (wrapper switch
            {
                "request failed" => new RequestFailedException(0, "The request failed.", null, refusal),
                "two levels" => new InvalidOperationException("outer", new RequestFailedException(0, "The request failed.", null, refusal)),
                _ => new InvalidOperationException("outer", new AggregateException(new IOException("first"), refusal)),
            }));
        var provider = harness.CreateProvider();

        var thrown = await Assert.ThrowsAsync<ReadOnlyGuardException>(() => AnalyzeAsync(provider, SubscriptionScope(), TestContext.Current.CancellationToken));

        Assert.Same(refusal, thrown);
    }

    // 19.8: the caller cancels while a request is in flight; the analyzer throws a cancellation and nothing was reported to the context for the request that was in flight.

    [Fact]
    public async Task A_caller_that_cancels_while_the_discovery_is_in_flight_gets_a_cancellation_and_nothing_is_reported()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        harness.Handler.Override(
            IsVaultQuery,
            _ =>
            {
                source.Cancel();
                throw new IOException("The connection was torn down.");
            });
        var provider = harness.CreateProvider();
        var context = new AnalyzerContext(SubscriptionScope());

        var exception = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => provider.Analyzers[0].AnalyzeAsync(context, source.Token));

        Assert.Equal(source.Token, exception.CancellationToken);
        Assert.Null(exception.InnerException);
        Assert.Empty(context.Skipped);
        Assert.Empty(context.Assets);
        Assert.Equal(0, context.ResourcesExamined);
    }

    [Fact]
    public async Task A_caller_that_cancels_while_a_certificate_list_is_in_flight_gets_a_cancellation_and_nothing_is_reported()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        harness.Handler.Override(
            request => CertificateFixtures.IsListOf(request, CertificateFixtures.MainHost),
            _ =>
            {
                source.Cancel();
                throw new IOException("The connection was torn down.");
            });
        var provider = harness.CreateProvider();
        var context = new AnalyzerContext(VaultScope(CertificateFixtures.MainHost));

        var exception = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => provider.Analyzers[0].AnalyzeAsync(context, source.Token));

        Assert.Equal(source.Token, exception.CancellationToken);
        Assert.Empty(context.Skipped);
        Assert.Empty(context.Assets);
        Assert.Equal(0, context.ResourcesExamined);
    }

    [Fact]
    public async Task After_a_cancellation_the_vaults_that_have_not_started_are_not_read()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        ReturnRows(harness, "kv-qday-cancel-1", "kv-qday-cancel-2", "kv-qday-cancel-3");
        harness.Handler.Override(
            request => IsHost(request, "kv-qday-cancel-1"),
            _ =>
            {
                source.Cancel();
                throw new IOException("The connection was torn down.");
            });
        harness.Handler.Override(request => IsHost(request, "kv-qday-cancel-2") || IsHost(request, "kv-qday-cancel-3"), _ => Refusal());
        var provider = ProviderWithLimit(harness, 1);
        var context = new AnalyzerContext(SubscriptionScope());

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => provider.Analyzers[0].AnalyzeAsync(context, source.Token));

        Assert.DoesNotContain(harness.Handler.Requests, request => IsHost(request, "kv-qday-cancel-2") || IsHost(request, "kv-qday-cancel-3"));
        Assert.Empty(context.Skipped);
    }

    [Fact]
    public async Task A_cancelled_token_throws_before_anything_is_sent()
    {
        using var harness = new AzureTestHarness();
        using var source = new CancellationTokenSource();
        await source.CancelAsync();
        var provider = harness.CreateProvider();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => AnalyzeAsync(provider, SubscriptionScope(), source.Token));

        Assert.Empty(harness.Handler.Requests);
    }

    // The discovery is QDay's own code around an SDK call (the run cache), so a bug in it is not taken for an answer that could not be read: the narrow entry point of the
    // mapping is used. The bug is a logger that throws while the cache logs what it found, after the answer was read.
    [Fact]
    public async Task A_bug_in_the_discovery_is_thrown_as_it_is_and_not_taken_for_an_unreadable_answer()
    {
        using var harness = new AzureTestHarness();
        var provider = harness.CreateProvider();
        var context = new AnalyzerContext(SubscriptionScope(), new ThrowingLogger());

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() => provider.Analyzers[0].AnalyzeAsync(context, TestContext.Current.CancellationToken));

        Assert.Equal("A bug in a logger.", exception.Message);
        Assert.Empty(context.Skipped);
        Assert.Empty(context.Assets);
    }

    // Of two bugs the one of the lowest vault surfaces: with a limit of one the vaults are read one after the other, so the order of the failures is the order of the vaults.
    [Fact]
    public async Task Of_two_bugs_the_one_of_the_lowest_vault_surfaces()
    {
        using var harness = new AzureTestHarness();
        ReturnRows(harness, "kv-qday-lowest-a", "kv-qday-lowest-b");
        harness.Handler.Override(request => IsHost(request, "kv-qday-lowest-a"), _ => throw new NotSupportedException("first"));
        harness.Handler.Override(request => IsHost(request, "kv-qday-lowest-b"), _ => throw new NotSupportedException("second"));
        var provider = ProviderWithLimit(harness, 1);

        var thrown = await Assert.ThrowsAsync<NotSupportedException>(() => AnalyzeAsync(provider, SubscriptionScope(), TestContext.Current.CancellationToken));

        Assert.Equal("first", thrown.Message);
    }

    // The caller cancelled between two vaults (what the first vault logged made the token cancelled): the second vault was never read, so there is no result for it. The caller gets a
    // cancellation, not a null reference when the results are reported.
    [Fact]
    public async Task A_caller_that_cancelled_between_two_vaults_gets_a_cancellation_and_not_a_null_reference()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        ReturnRows(harness, "kv-qday-between-a", "kv-qday-between-b");
        harness.Handler.Override(request => request.Url.IdnHost.StartsWith("kv-qday-between-", StringComparison.Ordinal), _ => Refusal());
        var provider = ProviderWithLimit(harness, 1);
        var context = new AnalyzerContext(SubscriptionScope(), new CancellingLogger(source));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => provider.Analyzers[0].AnalyzeAsync(context, source.Token));

        Assert.DoesNotContain(harness.Handler.Requests, request => IsHost(request, "kv-qday-between-b"));
    }

    // The public network access that the row says reaches the reader, which says in its log that a role will not help from this network.
    [Fact]
    public async Task The_public_network_access_of_the_row_reaches_the_reader()
    {
        using var harness = new AzureTestHarness();
        var logs = new ListLoggerFactory();
        harness.Handler.Override(IsVaultQuery, _ => GraphAnswer([VaultRow("kv-qday-publicaccess", UriOf("kv-qday-publicaccess")).Replace("\"publicNetworkAccess\":\"Enabled\"", "\"publicNetworkAccess\":\"Disabled\"", StringComparison.Ordinal)]));
        harness.Handler.Override(request => IsHost(request, "kv-qday-publicaccess"), _ => Refusal());
        var provider = harness.CreateProvider();
        var context = new AnalyzerContext(SubscriptionScope(), logs.CreateLogger("test"));

        await provider.Analyzers[0].AnalyzeAsync(context, TestContext.Current.CancellationToken);

        Assert.Contains(logs.Entries, entry => entry.Message.Contains("public network access disabled", StringComparison.Ordinal));
    }

    // A5: a bug is not hidden behind a cancellation. The first read cancels the caller's token and throws an exception that nothing maps; with a limit of one the second vault is not read.
    [Fact]
    public async Task A_bug_that_a_read_throws_while_the_caller_cancels_surfaces_and_is_not_hidden_behind_the_cancellation()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        ReturnRows(harness, "kv-qday-hidden-a", "kv-qday-hidden-b");
        harness.Handler.Override(
            request => IsHost(request, "kv-qday-hidden-a"),
            _ =>
            {
                source.Cancel();
                throw new NotSupportedException("A bug.");
            });
        harness.Handler.Override(request => IsHost(request, "kv-qday-hidden-b"), _ => Refusal());
        var provider = ProviderWithLimit(harness, 1);
        var context = new AnalyzerContext(SubscriptionScope());

        var thrown = await Assert.ThrowsAsync<NotSupportedException>(() => provider.Analyzers[0].AnalyzeAsync(context, source.Token));

        Assert.Equal("A bug.", thrown.Message);
        Assert.DoesNotContain(harness.Handler.Requests, request => IsHost(request, "kv-qday-hidden-b"));
        Assert.Empty(context.Skipped);
    }

    // A5: of a kept cancellation (the vault of the lowest index) and a kept bug, the bug surfaces. The two vaults are read at the same time: the second one is held until the first
    // has cancelled the caller's token, and then throws.
    [Fact]
    public async Task Of_a_kept_cancellation_and_a_kept_bug_the_bug_surfaces_whichever_vault_is_the_lower()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        ReturnRows(harness, "kv-qday-kept-a", "kv-qday-kept-b");
        var secondArrived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var firstCancelled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        harness.Handler.OverrideAsync(
            request => IsHost(request, "kv-qday-kept-a"),
            async (_, _) =>
            {
                await secondArrived.Task.WaitAsync(TimeSpan.FromSeconds(ThirtySeconds), CancellationToken.None).ConfigureAwait(false);
                source.Cancel();
                firstCancelled.TrySetResult();
                throw new IOException("The connection was torn down.");
            });
        harness.Handler.OverrideAsync(
            request => IsHost(request, "kv-qday-kept-b"),
            async (_, _) =>
            {
                secondArrived.TrySetResult();
                await firstCancelled.Task.WaitAsync(TimeSpan.FromSeconds(ThirtySeconds), CancellationToken.None).ConfigureAwait(false);
                throw new NotSupportedException("A bug.");
            });
        var provider = ProviderWithLimit(harness, 2);

        var thrown = await Assert.ThrowsAsync<NotSupportedException>(() => provider.Analyzers[0].AnalyzeAsync(new AnalyzerContext(SubscriptionScope()), source.Token));

        Assert.Equal("A bug.", thrown.Message);
    }

    // A5: when only cancellations were kept, the caller gets the cancellation.
    [Fact]
    public async Task When_only_cancellations_were_kept_the_caller_gets_a_cancellation_with_its_own_token()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        ReturnRows(harness, "kv-qday-onlycancel-a", "kv-qday-onlycancel-b");
        harness.Handler.Override(
            request => IsHost(request, "kv-qday-onlycancel-a"),
            _ =>
            {
                source.Cancel();
                throw new IOException("The connection was torn down.");
            });
        harness.Handler.Override(request => IsHost(request, "kv-qday-onlycancel-b"), _ => Refusal());
        var provider = ProviderWithLimit(harness, 1);

        var exception = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => provider.Analyzers[0].AnalyzeAsync(new AnalyzerContext(SubscriptionScope()), source.Token));

        Assert.Equal(source.Token, exception.CancellationToken);
    }

    // A5: an integrity failure wins over a kept bug and over a cancellation, also when the bug is the vault of the lower index and the caller has cancelled. The vaults are read at the same
    // time: the first one waits until the second has been refused by the guard, then cancels the caller's token and throws a bug.
    [Fact]
    public async Task A_refusal_of_the_guard_wins_over_a_kept_bug_of_a_lower_vault_and_over_a_cancellation()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        ReturnRows(harness, "kv-qday-wins-a", "kv-qday-wins-b");
        var refused = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var refusal = new ReadOnlyGuardException("refused");
        harness.Handler.OverrideAsync(
            request => IsHost(request, "kv-qday-wins-a"),
            async (_, _) =>
            {
                await refused.Task.WaitAsync(TimeSpan.FromSeconds(ThirtySeconds), CancellationToken.None).ConfigureAwait(false);
                source.Cancel();
                throw new NotSupportedException("A bug.");
            });
        harness.Handler.Override(
            request => IsHost(request, "kv-qday-wins-b"),
            _ =>
            {
                refused.TrySetResult();
                throw refusal;
            });
        var provider = ProviderWithLimit(harness, 2);

        var thrown = await Assert.ThrowsAsync<ReadOnlyGuardException>(() => provider.Analyzers[0].AnalyzeAsync(new AnalyzerContext(SubscriptionScope()), source.Token));

        Assert.Same(refusal, thrown);
    }

    [Fact]
    public async Task A_bug_in_a_vault_read_is_thrown_as_it_is()
    {
        using var harness = new AzureTestHarness();
        ReturnRows(harness, "kv-qday-onlybug");
        harness.Handler.Override(request => IsHost(request, "kv-qday-onlybug"), _ => throw new NotSupportedException("A bug."));
        var provider = harness.CreateProvider();

        var exception = await Assert.ThrowsAsync<NotSupportedException>(() => AnalyzeAsync(provider, SubscriptionScope(), TestContext.Current.CancellationToken));

        Assert.Equal("A bug.", exception.Message);
    }

    [Fact]
    public async Task The_descriptor_names_the_analyzer_its_resource_types_and_scope_kinds()
    {
        using var harness = new AzureTestHarness();
        var provider = harness.CreateProvider();

        // The certificate analyzer comes first; the key analyzer follows it.
        Assert.Equal(2, provider.Analyzers.Count);
        var analyzer = Assert.IsType<KeyVaultCertificateAnalyzer>(provider.Analyzers[0]);
        Assert.IsType<KeyVaultKeyAnalyzer>(provider.Analyzers[1]);
        var descriptor = analyzer.Descriptor;

        Assert.Equal(("azure.keyvault.certificates", "Key Vault certificates"), (descriptor.Id, descriptor.DisplayName));
        Assert.Equal(["Microsoft.KeyVault/vaults/certificates"], descriptor.ResourceTypes);
        Assert.Equal(["subscription", "vault"], descriptor.ScopeKinds);
        Assert.Equal(2, descriptor.Permissions.Count);
        await Task.CompletedTask;
    }

    // Cancels the token of the caller as soon as a warning is logged: the reader logs one when it skips a vault.
    private sealed class CancellingLogger(CancellationTokenSource source) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (logLevel == LogLevel.Warning)
            {
                source.Cancel();
            }
        }
    }

    // GAP: a refusal of the guard that came wrapped out of a read is thrown as itself, and not as the wrapper. The reader's warning about a skipped vault is where the logger throws.
    [Fact]
    public async Task A_refusal_of_the_guard_that_a_read_threw_wrapped_is_thrown_as_itself_by_the_analyzer()
    {
        using var harness = new AzureTestHarness();
        ReturnRows(harness, "kv-qday-wrapped-a");
        harness.Handler.Override(request => IsHost(request, "kv-qday-wrapped-a"), _ => Refusal());
        var refusal = new ReadOnlyGuardException("refused");
        var provider = ProviderWithLimit(harness, 1);
        var context = new AnalyzerContext(SubscriptionScope(), new WarningThrowsLogger(new AggregateException(refusal)));

        var thrown = await Assert.ThrowsAsync<ReadOnlyGuardException>(() => provider.Analyzers[0].AnalyzeAsync(context, TestContext.Current.CancellationToken));

        Assert.Same(refusal, thrown);
    }

    // GAP: a cancellation that a read leaves although the caller did not cancel is thrown, and the analysis does not go on with a vault that has no result.
    [Fact]
    public async Task A_cancellation_that_a_read_left_without_the_caller_cancelling_is_thrown_and_not_a_null_reference()
    {
        using var harness = new AzureTestHarness();
        ReturnRows(harness, "kv-qday-uncalled-a");
        harness.Handler.Override(request => IsHost(request, "kv-qday-uncalled-a"), _ => Refusal());
        var provider = ProviderWithLimit(harness, 1);
        var context = new AnalyzerContext(SubscriptionScope(), new WarningThrowsLogger(new OperationCanceledException("not the caller")));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => provider.Analyzers[0].AnalyzeAsync(context, TestContext.Current.CancellationToken));
    }

    // GAP: a caller that cancelled gets a cancellation with its own token, also when the cancellation that a read left carries another token (a timeout of the request).
    [Fact]
    public async Task A_caller_that_cancelled_gets_a_cancellation_with_its_own_token_and_not_the_one_a_read_left()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        using var other = new CancellationTokenSource();
        ReturnRows(harness, "kv-qday-owntoken-a");
        harness.Handler.Override(request => IsHost(request, "kv-qday-owntoken-a"), _ => Refusal());
        var provider = ProviderWithLimit(harness, 1);
        var context = new AnalyzerContext(SubscriptionScope(), new WarningThrowsLogger(new OperationCanceledException("A timeout.", null, other.Token), source));

        var exception = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => provider.Analyzers[0].AnalyzeAsync(context, source.Token));

        Assert.Equal(source.Token, exception.CancellationToken);
    }

    private sealed class WarningThrowsLogger(Exception toThrow, CancellationTokenSource? cancelFirst = null) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (logLevel == LogLevel.Warning)
            {
                cancelFirst?.Cancel();
                throw toThrow;
            }
        }
    }

    private sealed class ThrowingLogger : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            throw new InvalidOperationException("A bug in a logger.");
    }
}

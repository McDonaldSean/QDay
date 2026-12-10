// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net;

using Azure;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

public class TenantCacheTests
{
    private static bool IsTenantList(RecordedRequest request) => request.Method == "GET" && request.Url.AbsolutePath == "/tenants";

    private static int TenantRequests(AzureTestHarness harness) => harness.Handler.Requests.Count(IsTenantList);

    [Fact]
    public async Task Two_calls_cause_one_request()
    {
        using var harness = new AzureTestHarness();
        var cache = new TenantCache(harness.CreateClients().ArmClient);

        var first = await cache.GetAsync(TestContext.Current.CancellationToken);
        var second = await cache.GetAsync(TestContext.Current.CancellationToken);

        Assert.Same(first, second);
        Assert.Equal(1, TenantRequests(harness));
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task Concurrent_calls_cause_one_request()
    {
        using var harness = new AzureTestHarness();
        var cache = new TenantCache(harness.CreateClients().ArmClient);

        var tenants = await Task.WhenAll(Enumerable.Range(0, 10).Select(_ => Task.Run(() => cache.GetAsync(TestContext.Current.CancellationToken), TestContext.Current.CancellationToken)));

        Assert.All(tenants, tenant => Assert.Same(tenants[0], tenant));
        Assert.Equal(1, TenantRequests(harness));
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task A_failure_is_thrown_and_not_remembered()
    {
        using var harness = new AzureTestHarness();
        var fail = true;
        harness.Handler.Override(
            request => fail && IsTenantList(request),
            _ => CertificateFixtures.ServiceError(HttpStatusCode.InternalServerError, "InternalServerError"));
        var cache = new TenantCache(harness.CreateClients().ArmClient);

        await Assert.ThrowsAsync<RequestFailedException>(() => cache.GetAsync(TestContext.Current.CancellationToken));

        fail = false;
        var tenant = await cache.GetAsync(TestContext.Current.CancellationToken);

        Assert.NotNull(tenant);
        Assert.Equal(2, TenantRequests(harness));
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task An_empty_tenant_list_throws()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsTenantList, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{\"value\":[]}"));
        var cache = new TenantCache(harness.CreateClients().ArmClient);

        await Assert.ThrowsAsync<InvalidDataException>(() => cache.GetAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_caller_whose_token_is_cancelled_stops_waiting_while_another_caller_still_gets_the_tenant()
    {
        using var harness = new AzureTestHarness();
        using var reached = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        harness.Handler.Override(
            IsTenantList,
            _ =>
            {
                reached.Set();
                Assert.True(release.Wait(TimeSpan.FromSeconds(30)), "The test never released the tenant request.");
                return FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{\"value\":[{\"id\":\"/tenants/22222222-2222-2222-2222-222222222222\",\"tenantId\":\"22222222-2222-2222-2222-222222222222\"}]}");
            });
        var cache = new TenantCache(harness.CreateClients().ArmClient);
        using var impatient = new CancellationTokenSource();

        var first = cache.GetAsync(impatient.Token);
        var second = cache.GetAsync(TestContext.Current.CancellationToken);
        Assert.True(reached.Wait(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken), "The tenant request was never sent.");

        await impatient.CancelAsync();

        // The first caller stops waiting at once, although the request is still in flight.
        var stopped = await Record.ExceptionAsync(() => first.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        Assert.IsAssignableFrom<OperationCanceledException>(stopped);
        Assert.False(second.IsCompleted);

        release.Set();
        var tenant = await second;

        Assert.NotNull(tenant);
        Assert.Equal(1, TenantRequests(harness));
    }

    [Fact]
    public async Task A_cancelled_token_throws_without_a_request()
    {
        using var harness = new AzureTestHarness();
        var cache = new TenantCache(harness.CreateClients().ArmClient);
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cache.GetAsync(cancelled.Token));

        Assert.Empty(harness.Handler.Requests);
    }

    [Fact]
    public void A_cancelled_token_throws_at_the_call_so_that_no_lookup_is_started_for_a_caller_that_has_gone()
    {
        using var harness = new AzureTestHarness();
        var cache = new TenantCache(harness.CreateClients().ArmClient);
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();

        // The call itself throws, before a lookup can be started on the thread pool: a returned task that is cancelled would not show that.
        var thrown = Assert.ThrowsAny<OperationCanceledException>(() => { _ = cache.GetAsync(cancelled.Token); });

        Assert.Equal(cancelled.Token, thrown.CancellationToken);
        Assert.Empty(harness.Handler.Requests);
    }
}

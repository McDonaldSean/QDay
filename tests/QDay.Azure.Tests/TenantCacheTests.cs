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

    private static HttpResponseMessage TenantAnswer() =>
        FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{\"value\":[{\"id\":\"/tenants/22222222-2222-2222-2222-222222222222\",\"tenantId\":\"22222222-2222-2222-2222-222222222222\"}]}");

    // A1 (e), the first part of (a) and (b): when the last caller has cancelled while the request is held, the request is cancelled (the handler sees its token cancelled) and forgotten:
    // the next caller starts a new request and gets the tenant.
    [Fact]
    public async Task When_every_caller_has_cancelled_the_request_is_cancelled_and_a_later_caller_starts_a_new_one()
    {
        using var harness = new AzureTestHarness();
        var held = new HeldRequests();
        var requests = 0;
        harness.Handler.OverrideAsync(
            IsTenantList,
            (_, token) => Interlocked.Increment(ref requests) == 1 ? held.HoldAsync(TenantAnswer, token) : Task.FromResult(TenantAnswer()));
        var cache = new TenantCache(harness.CreateClients().ArmClient);
        using var one = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        using var two = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        var first = cache.GetAsync(one.Token);
        var second = cache.GetAsync(two.Token);
        await held.Arrived;
        await one.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
        await two.CancelAsync();
        var exception = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => second);
        Assert.Equal(two.Token, exception.CancellationToken);

        // The request that was in flight was cancelled by the last caller that left.
        await held.SawCancellation;

        var later = await cache.GetAsync(TestContext.Current.CancellationToken);

        Assert.NotNull(later);
        Assert.Equal(2, TenantRequests(harness));
    }

    // A1 (e), (c): of two callers one cancels. The request goes on, the other caller gets the tenant, and exactly one request was sent.
    [Fact]
    public async Task When_one_of_two_callers_cancels_the_request_goes_on_and_the_other_caller_gets_the_tenant()
    {
        using var harness = new AzureTestHarness();
        var held = new HeldRequests();
        harness.Handler.OverrideAsync(IsTenantList, (_, token) => held.HoldAsync(TenantAnswer, token));
        var cache = new TenantCache(harness.CreateClients().ArmClient);
        using var leaving = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        var cancelled = cache.GetAsync(leaving.Token);
        var staying = cache.GetAsync(TestContext.Current.CancellationToken);
        await held.Arrived;
        await leaving.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelled);

        Assert.False(held.HasSeenCancellation);
        Assert.False(staying.IsCompleted);

        held.Release();
        var tenant = await staying;
        var next = await cache.GetAsync(TestContext.Current.CancellationToken);

        Assert.Same(tenant, next);
        Assert.Equal(1, TenantRequests(harness));
    }

    // A1 (e): a failed request is still not kept, and it is also not kept when the request that failed was the one that the last caller cancelled.
    [Fact]
    public async Task A_request_that_was_cancelled_because_nobody_waited_does_not_fail_the_next_caller()
    {
        using var harness = new AzureTestHarness();
        var held = new HeldRequests();
        var requests = 0;
        harness.Handler.OverrideAsync(
            IsTenantList,
            (_, token) => Interlocked.Increment(ref requests) == 1 ? held.HoldAsync(() => CertificateFixtures.ServiceError(HttpStatusCode.InternalServerError, "InternalServerError"), token, honourCancellation: false) : Task.FromResult(TenantAnswer()));
        var cache = new TenantCache(harness.CreateClients().ArmClient);
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        var only = cache.GetAsync(source.Token);
        await held.Arrived;
        await source.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => only);
        await held.SawCancellation;

        // The cancelled request now fails (a transport that did not look at the token). Nobody waits for it, and the next caller does not get its failure.
        held.Release();
        var tenant = await cache.GetAsync(TestContext.Current.CancellationToken);

        Assert.NotNull(tenant);
        Assert.Equal(2, TenantRequests(harness));
    }

    // GAP: a request that failed with a cancellation that no caller asked for (a timeout) is not kept: the next caller starts a new request and gets the tenant.
    [Fact]
    public async Task A_request_that_failed_with_a_cancellation_nobody_asked_for_is_not_kept()
    {
        using var harness = new AzureTestHarness();
        var requests = 0;
        harness.Handler.Override(IsTenantList, _ => Interlocked.Increment(ref requests) == 1 ? throw new TaskCanceledException("A timeout.") : TenantAnswer());
        var cache = new TenantCache(harness.CreateClients().ArmClient);

        await Assert.ThrowsAnyAsync<Exception>(() => cache.GetAsync(TestContext.Current.CancellationToken));
        var tenant = await cache.GetAsync(TestContext.Current.CancellationToken);

        Assert.NotNull(tenant);
        Assert.Equal(2, TenantRequests(harness));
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

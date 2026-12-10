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
    public async Task A_cancelled_token_throws_without_a_request()
    {
        using var harness = new AzureTestHarness();
        var cache = new TenantCache(harness.CreateClients().ArmClient);
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cache.GetAsync(cancelled.Token));

        Assert.Empty(harness.Handler.Requests);
    }
}

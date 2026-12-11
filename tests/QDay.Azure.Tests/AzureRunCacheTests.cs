// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Net;
using System.Text.Json;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

using QDay.Azure.Internal;
using QDay.Core.Scanning;

using static QDay.Azure.Tests.EngineTestHelpers;

namespace QDay.Azure.Tests;

/// <summary>
/// Section 11.1 and 19.8: the run cache. Registered subscriptions are batched, a batch is one query per run that all callers share, a failed batch fails every caller with the same
/// exception and is not asked again, and a caller that cancelled stops waiting while the query goes on for the next caller.
/// </summary>
public class AzureRunCacheTests
{
    private const string First = "11111111-1111-1111-1111-111111111111";
    private const string Second = "00000000-0000-0000-0000-000000000002";
    private const string Third = "00000000-0000-0000-0000-000000000003";
    private const int SixtySeconds = 60_000;

    private static AzureRunCache NewCache(AzureTestHarness harness, ILogger? logger = null) => new(harness.CreateClients(), logger ?? NullLogger.Instance);

    private static string[] SubscriptionsOf(RecordedRequest request)
    {
        using var document = JsonDocument.Parse(request.Body!);
        return [.. document.RootElement.GetProperty("subscriptions").EnumerateArray().Select(item => item.GetString()!)];
    }

    private static string Guid(int number) => "00000000-0000-0000-0000-" + number.ToString("D12", CultureInfo.InvariantCulture);

    [Fact]
    public async Task Two_registered_subscriptions_cause_one_request_that_names_both()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsVaultQuery, _ => GraphAnswer([VaultRow("kv-qday-one", "https://kv-qday-one.vault.azure.net/", First), VaultRow("kv-qday-two", "https://kv-qday-two.vault.azure.net/", Second)]));
        var cache = NewCache(harness);
        cache.RegisterSubscriptions([First, Second]);

        var one = await cache.GetVaultsAsync(First, TestContext.Current.CancellationToken);
        var two = await cache.GetVaultsAsync(Second, TestContext.Current.CancellationToken);

        var query = Assert.Single(harness.Handler.Requests, IsVaultQuery);
        Assert.Equal(new[] { First, Second }.Order(StringComparer.Ordinal), SubscriptionsOf(query).Order(StringComparer.Ordinal));

        // Each subscription gets the rows of its own.
        Assert.Equal("kv-qday-one", Assert.Single(one.Vaults).Name);
        Assert.Equal("kv-qday-two", Assert.Single(two.Vaults).Name);
    }

    [Fact]
    public async Task A_subscription_that_was_never_registered_gets_a_batch_of_its_own()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsVaultQuery, _ => GraphAnswer([]));
        var cache = NewCache(harness);
        cache.RegisterSubscriptions([First, Second]);

        await cache.GetVaultsAsync(First, TestContext.Current.CancellationToken);
        await cache.GetVaultsAsync(Third, TestContext.Current.CancellationToken);
        await cache.GetVaultsAsync(Third, TestContext.Current.CancellationToken);

        // One query for the registered batch, one for the stranger, and the stranger's batch is kept: the second call for it sent nothing.
        var queries = harness.Handler.Requests.Where(IsVaultQuery).ToArray();
        Assert.Equal(2, queries.Length);
        Assert.Equal(new[] { First, Second }.Order(StringComparer.Ordinal), SubscriptionsOf(queries[0]).Order(StringComparer.Ordinal));
        Assert.Equal([Third], SubscriptionsOf(queries[1]));
    }

    [Fact]
    public async Task A_batch_holds_at_most_one_hundred_subscriptions_and_each_batch_is_asked_once()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsVaultQuery, _ => GraphAnswer([]));
        var cache = NewCache(harness);
        var ids = Enumerable.Range(1, 101).Select(Guid).ToArray();
        cache.RegisterSubscriptions(ids);

        foreach (var id in ids)
        {
            await cache.GetVaultsAsync(id, TestContext.Current.CancellationToken);
        }

        var queries = harness.Handler.Requests.Where(IsVaultQuery).ToArray();
        Assert.Equal(2, queries.Length);
        Assert.Equal(ids.Take(100).Order(StringComparer.Ordinal), SubscriptionsOf(queries[0]).Order(StringComparer.Ordinal));
        Assert.Equal([ids[100]], SubscriptionsOf(queries[1]));
    }

    [Fact]
    public async Task An_id_that_is_registered_twice_is_in_one_batch_once_and_one_that_comes_after_the_query_started_gets_a_new_batch()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsVaultQuery, _ => GraphAnswer([]));
        var cache = NewCache(harness);
        cache.RegisterSubscriptions([First, First]);
        await cache.GetVaultsAsync(First, TestContext.Current.CancellationToken);

        cache.RegisterSubscriptions([First, Second]);
        await cache.GetVaultsAsync(Second, TestContext.Current.CancellationToken);

        var queries = harness.Handler.Requests.Where(IsVaultQuery).ToArray();
        Assert.Equal(2, queries.Length);
        Assert.Equal([First], SubscriptionsOf(queries[0]));
        Assert.Equal([Second], SubscriptionsOf(queries[1]));
    }

    [Fact]
    public async Task The_truncated_flag_of_the_batch_is_given_to_each_subscription_of_it()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsVaultQuery, _ => GraphAnswer([VaultRow("kv-qday-one", "https://kv-qday-one.vault.azure.net/", First)], truncated: true));
        var cache = NewCache(harness);
        cache.RegisterSubscriptions([First, Second]);

        var one = await cache.GetVaultsAsync(First, TestContext.Current.CancellationToken);
        var two = await cache.GetVaultsAsync(Second, TestContext.Current.CancellationToken);

        Assert.True(one.Truncated);
        Assert.True(two.Truncated);
        Assert.Empty(two.Vaults);
    }

    [Fact]
    public async Task A_failed_batch_fails_every_caller_with_the_same_exception_and_the_query_is_not_sent_again()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsVaultQuery, _ => CertificateFixtures.ServiceError(HttpStatusCode.InternalServerError, "InternalError"));
        var cache = NewCache(harness);
        cache.RegisterSubscriptions([First, Second]);

        var one = await Assert.ThrowsAnyAsync<Exception>(() => cache.GetVaultsAsync(First, TestContext.Current.CancellationToken));
        var two = await Assert.ThrowsAnyAsync<Exception>(() => cache.GetVaultsAsync(Second, TestContext.Current.CancellationToken));
        var again = await Assert.ThrowsAnyAsync<Exception>(() => cache.GetVaultsAsync(First, TestContext.Current.CancellationToken));

        Assert.Same(one, two);
        Assert.Same(one, again);
        Assert.Single(harness.Handler.Requests, IsVaultQuery);
    }

    // GAP: a query that failed with a cancellation that no caller asked for (a timeout) is kept like any other failure: every caller gets the same exception, and it is not sent again.
    [Fact]
    public async Task A_batch_that_failed_with_a_cancellation_nobody_asked_for_is_kept_and_not_sent_again()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsVaultQuery, _ => throw new TaskCanceledException("A timeout."));
        var cache = NewCache(harness);
        cache.RegisterSubscriptions([First]);

        var one = await Assert.ThrowsAnyAsync<Exception>(() => cache.GetVaultsAsync(First, TestContext.Current.CancellationToken));
        var two = await Assert.ThrowsAnyAsync<Exception>(() => cache.GetVaultsAsync(First, TestContext.Current.CancellationToken));

        Assert.Same(one, two);
        Assert.Single(harness.Handler.Requests, IsVaultQuery);
    }

    [Fact]
    public async Task Concurrent_callers_cause_one_request()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsVaultQuery, _ => GraphAnswer([VaultRow("kv-qday-one", "https://kv-qday-one.vault.azure.net/", First)]));
        var cache = NewCache(harness);
        cache.RegisterSubscriptions([First, Second]);

        var results = await Task.WhenAll(Enumerable.Range(0, 16).Select(i => Task.Run(() => cache.GetVaultsAsync(i % 2 == 0 ? First : Second, TestContext.Current.CancellationToken), TestContext.Current.CancellationToken)));

        Assert.Equal(16, results.Length);
        Assert.Single(harness.Handler.Requests, IsVaultQuery);
        Assert.Equal(8, results.Count(result => result.Vaults.Count == 1));
    }

    // 19.8 and A1 (c): of two callers of one batch, one cancels while the query is in flight. It gets its cancellation, the query goes on, the other caller gets the rows of the
    // same request, and so does a later caller (one request in all).
    [Fact]
    public async Task A_caller_that_cancelled_while_the_batch_was_in_flight_gets_its_cancellation_and_the_other_caller_and_the_next_caller_get_the_rows_of_the_same_request()
    {
        using var harness = new AzureTestHarness();
        var held = new HeldRequests();
        harness.Handler.OverrideAsync(IsVaultQuery, (_, token) => held.HoldAsync(() => GraphAnswer([VaultRow("kv-qday-one", "https://kv-qday-one.vault.azure.net/", First)]), token));
        var cache = NewCache(harness);
        cache.RegisterSubscriptions([First]);
        using var leaving = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        var cancelled = cache.GetVaultsAsync(First, leaving.Token);
        var staying = cache.GetVaultsAsync(First, TestContext.Current.CancellationToken);
        await held.Arrived;
        await leaving.CancelAsync();
        var exception = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelled);
        Assert.Equal(leaving.Token, exception.CancellationToken);

        // The caller that stays is still waiting for a query that goes on: its request was not cancelled.
        Assert.False(held.HasSeenCancellation);
        Assert.False(staying.IsCompleted);

        held.Release();
        var next = await cache.GetVaultsAsync(First, TestContext.Current.CancellationToken);

        Assert.Equal("kv-qday-one", Assert.Single((await staying).Vaults).Name);
        Assert.Equal("kv-qday-one", Assert.Single(next.Vaults).Name);
        Assert.Single(harness.Handler.Requests, IsVaultQuery);
    }

    // A1 (a) and (b): when the last caller of a batch has cancelled while its request is held, the request is cancelled (the handler sees its token cancelled) and the query is forgotten:
    // the next caller of the batch starts a new query and gets the vaults, and does not get the cancellation of the old one.
    [Fact]
    public async Task When_every_caller_of_a_batch_has_cancelled_the_request_is_cancelled_and_a_later_caller_starts_a_new_query()
    {
        using var harness = new AzureTestHarness();
        var held = new HeldRequests();
        var queries = 0;
        harness.Handler.OverrideAsync(
            IsVaultQuery,
            (_, token) => Interlocked.Increment(ref queries) == 1
                ? held.HoldAsync(() => GraphAnswer([]), token)
                : Task.FromResult(GraphAnswer([VaultRow("kv-qday-one", "https://kv-qday-one.vault.azure.net/", First)])));
        var cache = NewCache(harness);
        cache.RegisterSubscriptions([First]);
        using var one = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        using var two = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        var first = cache.GetVaultsAsync(First, one.Token);
        var second = cache.GetVaultsAsync(First, two.Token);
        await held.Arrived;
        await one.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
        await two.CancelAsync();
        var exception = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => second);
        Assert.Equal(two.Token, exception.CancellationToken);

        // The request that was in flight was cancelled by the last caller that left.
        await held.SawCancellation;

        var later = await cache.GetVaultsAsync(First, TestContext.Current.CancellationToken);

        Assert.Equal("kv-qday-one", Assert.Single(later.Vaults).Name);
        Assert.Equal(2, harness.Handler.Requests.Count(IsVaultQuery));
    }

    // A1 (a), the second part: a transport that does not look at the token answers with a link to a next page after the callers have left. The loop looks at the token after every
    // answer, so no further page is asked for. Without a clock this cannot be proven for ever; the work that was queued to the thread pool is given the chance to run first.
    [Fact]
    public async Task After_every_caller_of_a_batch_has_cancelled_no_further_page_is_requested_even_when_the_transport_ignores_the_token()
    {
        using var harness = new AzureTestHarness();
        var held = new HeldRequests();
        var pages = 0;
        harness.Handler.OverrideAsync(
            IsVaultQuery,
            (_, token) =>
            {
                Interlocked.Increment(ref pages);
                return held.HoldAsync(() => GraphAnswer([], skipToken: "next-page"), token, honourCancellation: false);
            });
        var cache = NewCache(harness);
        cache.RegisterSubscriptions([First]);
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        var only = cache.GetVaultsAsync(First, source.Token);
        await held.Arrived;
        await source.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => only);
        await held.SawCancellation;
        held.Release();
        await HeldRequests.SettleAsync();

        Assert.Equal(1, Volatile.Read(ref pages));
        Assert.DoesNotContain(harness.Handler.Requests, request => IsVaultQuery(request) && request.Body!.Contains("skipToken", StringComparison.Ordinal));
    }

    // Rule 3: a cancellation that a caller did not ask for never reaches it. One caller stays, and many others join and leave while the query is in flight.
    [Fact]
    public async Task Callers_that_join_and_leave_never_cancel_the_query_of_a_caller_that_stays()
    {
        using var harness = new AzureTestHarness();
        var held = new HeldRequests();
        harness.Handler.OverrideAsync(IsVaultQuery, (_, token) => held.HoldAsync(() => GraphAnswer([VaultRow("kv-qday-one", "https://kv-qday-one.vault.azure.net/", First)]), token));
        var cache = NewCache(harness);
        cache.RegisterSubscriptions([First]);

        var staying = cache.GetVaultsAsync(First, TestContext.Current.CancellationToken);
        await held.Arrived;
        for (var i = 0; i < 20; i++)
        {
            using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
            var visitor = cache.GetVaultsAsync(First, source.Token);
            await source.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => visitor);
        }

        Assert.False(held.HasSeenCancellation);
        held.Release();

        Assert.Equal("kv-qday-one", Assert.Single((await staying).Vaults).Name);
        Assert.Single(harness.Handler.Requests, IsVaultQuery);
    }

    // The query of a batch is started under the lock: many callers released together cause one query, every time.
    [Fact]
    public async Task Many_callers_released_together_cause_one_query_every_time()
    {
        for (var round = 0; round < 100; round++)
        {
            using var harness = new AzureTestHarness();
            harness.Handler.Override(IsVaultQuery, _ => GraphAnswer([]));
            var cache = NewCache(harness);
            cache.RegisterSubscriptions([First]);
            using var barrier = new Barrier(32);
            var tasks = Enumerable.Range(0, 32).Select(_ => Task.Factory.StartNew(
                () =>
                {
                    barrier.SignalAndWait();
                    return cache.GetVaultsAsync(First, TestContext.Current.CancellationToken);
                },
                TestContext.Current.CancellationToken,
                TaskCreationOptions.LongRunning,
                TaskScheduler.Default).Unwrap()).ToArray();
            await Task.WhenAll(tasks);
            Assert.Single(harness.Handler.Requests, IsVaultQuery);
        }
    }

    // A call that was cancelled before it started throws at the call and does not start the query of its batch: the subscription that is registered after it is still in the one query.
    [Fact]
    public async Task A_call_that_was_cancelled_before_it_started_does_not_start_the_query_of_its_batch()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsVaultQuery, _ => GraphAnswer([]));
        var cache = NewCache(harness);
        cache.RegisterSubscriptions([First]);
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();
        Assert.ThrowsAny<OperationCanceledException>(() => { _ = cache.GetVaultsAsync(First, cancelled.Token); });

        cache.RegisterSubscriptions([Second]);
        await cache.GetVaultsAsync(First, TestContext.Current.CancellationToken);

        var query = Assert.Single(harness.Handler.Requests, IsVaultQuery);
        Assert.Contains(Second, query.Body, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("not-a-guid")]
    [InlineData("")]
    [InlineData("{11111111-1111-1111-1111-111111111111}")]
    public void A_subscription_id_that_is_not_a_guid_throws(string id)
    {
        using var harness = new AzureTestHarness();
        var cache = NewCache(harness);

        Assert.Throws<ArgumentException>(() => _ = cache.GetVaultsAsync(id, TestContext.Current.CancellationToken).IsCompleted);
    }

    [Fact]
    public async Task The_rows_that_were_dropped_and_the_vaults_that_were_found_are_logged_once_per_batch()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(
            IsVaultQuery,
            _ => GraphAnswer([VaultRow("kv-qday-one", "https://kv-qday-one.vault.azure.net/", First), "{\"name\":\"a row without an id\"}"]));
        var logs = new ListLoggerFactory();
        var cache = NewCache(harness, logs.CreateLogger("test"));
        cache.RegisterSubscriptions([First, Second]);

        await cache.GetVaultsAsync(First, TestContext.Current.CancellationToken);
        await cache.GetVaultsAsync(Second, TestContext.Current.CancellationToken);

        Assert.Equal("Resource Graph returned 1 row(s) that could not be used and were dropped.", Assert.Single(logs.Entries, entry => entry.Level == LogLevel.Warning).Message);
        Assert.Equal("Discovered 1 Key Vault(s) in 2 subscription(s).", Assert.Single(logs.Entries, entry => entry.Level == LogLevel.Information).Message);
    }

    [Fact]
    public void The_cache_of_a_run_is_the_same_for_every_context_of_the_run_and_another_for_another_run_or_key()
    {
        using var harness = new AzureTestHarness();
        var clients = harness.CreateClients();
        var key = new object();
        var state = new ScanRunState();

        var one = AzureRunCache.GetFor(state, key, clients, NullLogger.Instance);
        var again = AzureRunCache.GetFor(state, key, clients, NullLogger.Instance);
        var otherRun = AzureRunCache.GetFor(new ScanRunState(), key, clients, NullLogger.Instance);
        var otherKey = AzureRunCache.GetFor(state, new object(), clients, NullLogger.Instance);

        Assert.Same(one, again);
        Assert.NotSame(one, otherRun);
        Assert.NotSame(one, otherKey);
    }

    // Section 19.1: the shared query is started on the thread pool, so nothing of it is posted to the caller's SynchronizationContext.
    // The waits (30 and 35 seconds, and the timeout of the test) are only a net that turns a hang into a failure.
    [Fact(Timeout = SixtySeconds)]
    public void A_caller_on_a_context_that_never_runs_what_is_posted_to_it_gets_its_vaults_and_the_context_received_no_post()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsVaultQuery, _ => GraphAnswer([VaultRow("kv-qday-one", "https://kv-qday-one.vault.azure.net/", First)]));
        var cache = NewCache(harness);
        cache.RegisterSubscriptions([First]);
        var token = TestContext.Current.CancellationToken;
        var context = new NeverRunsContext();
        VaultDiscovery? result = null;
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            SynchronizationContext.SetSynchronizationContext(context);
            try
            {
                var task = cache.GetVaultsAsync(First, token);
                if (!task.Wait(TimeSpan.FromSeconds(30)))
                {
                    failure = new TimeoutException("A continuation was posted to the blocked context.");
                    return;
                }

                result = task.Result;
            }
            catch (Exception exception)
            {
                failure = exception;
            }
        });

        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(35)), "The thread did not finish.");

        Assert.Null(failure);
        Assert.Single(result!.Vaults);
        Assert.Equal(0, context.PostCount);
    }

    private sealed class NeverRunsContext : SynchronizationContext
    {
        private int _posts;

        public int PostCount => Volatile.Read(ref _posts);

        public override void Post(SendOrPostCallback d, object? state) => Interlocked.Increment(ref _posts);

        public override void Send(SendOrPostCallback d, object? state) => Interlocked.Increment(ref _posts);
    }
}

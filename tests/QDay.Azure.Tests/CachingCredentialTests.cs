// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Core;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>
/// Section 19.5: the token cache that all clients of one service share. The clock is a <see cref="SettableTimeProvider"/> and a request in flight is held by a gate,
/// so nothing here uses a sleep, a delay or the real clock to put events in order.
/// </summary>
public class CachingCredentialTests
{
    private static readonly DateTimeOffset Start = new(2030, 1, 1, 12, 0, 0, TimeSpan.Zero);

    private static CancellationToken Cancel => TestContext.Current.CancellationToken;

    private static TokenRequestContext Context(string scope = "scope-a", string? tenantId = null, string? claims = null, bool isCaeEnabled = false) =>
        new([scope], null, claims, tenantId, isCaeEnabled);

    private static AccessToken Token(string value, TimeSpan lifetime, TimeSpan? refreshAfter = null) =>
        new(value, Start + lifetime, refreshAfter is { } after ? Start + after : null);

    // Every request gets a token of its own number that lives for the given time, counted from Start (and not from the clock of the cache).
    private static ScriptedCredential Numbered(TimeSpan lifetime, bool gated = false) =>
        new((number, _) => Token("token-" + number, lifetime), gated);

    private static async Task<T> Finished<T>(Task<T> task) => await task.WaitAsync(TimeSpan.FromSeconds(30), Cancel);

    private static Task Finished(Task task) => task.WaitAsync(TimeSpan.FromSeconds(30), Cancel);

    [Fact]
    public async Task A_valid_token_is_asked_for_once_and_then_handed_out_from_the_cache()
    {
        var inner = Numbered(TimeSpan.FromHours(1));
        var cache = new CachingCredential(inner, new SettableTimeProvider(Start));

        var first = await cache.GetTokenAsync(Context(), Cancel);
        var second = await cache.GetTokenAsync(Context(), Cancel);

        Assert.Equal(("token-1", "token-1"), (first.Token, second.Token));
        Assert.Equal(1, inner.Calls);
    }

    [Theory]
    [InlineData(9, true)]
    [InlineData(10, true)]
    [InlineData(11, false)]
    public async Task A_token_that_expires_in_ten_minutes_or_less_is_asked_for_again(int minutesLeft, bool asksAgain)
    {
        var inner = Numbered(TimeSpan.FromMinutes(minutesLeft));
        var cache = new CachingCredential(inner, new SettableTimeProvider(Start));

        await cache.GetTokenAsync(Context(), Cancel);
        var second = await cache.GetTokenAsync(Context(), Cancel);

        Assert.Equal(asksAgain ? 2 : 1, inner.Calls);
        Assert.Equal(asksAgain ? "token-2" : "token-1", second.Token);
    }

    [Fact]
    public async Task A_token_is_asked_for_again_when_the_clock_has_moved_to_ten_minutes_before_its_expiry()
    {
        var clock = new SettableTimeProvider(Start);
        var inner = Numbered(TimeSpan.FromHours(1));
        var cache = new CachingCredential(inner, clock);
        await cache.GetTokenAsync(Context(), Cancel);

        clock.Advance(TimeSpan.FromMinutes(49));
        var before = await cache.GetTokenAsync(Context(), Cancel);
        clock.Advance(TimeSpan.FromMinutes(1));
        var at = await cache.GetTokenAsync(Context(), Cancel);

        Assert.Equal(("token-1", "token-2"), (before.Token, at.Token));
        Assert.Equal(2, inner.Calls);
    }

    [Fact]
    public async Task The_cache_uses_the_clock_it_was_given_and_not_the_real_one()
    {
        // The token expires in an hour of the fake clock, which is years before the real time, so a cache that read the real clock would ask every time.
        var inner = Numbered(TimeSpan.FromHours(1));
        var cache = new CachingCredential(inner, new SettableTimeProvider(Start));

        await cache.GetTokenAsync(Context(), Cancel);
        await cache.GetTokenAsync(Context(), Cancel);
        cache.GetToken(Context(), Cancel);

        Assert.Equal(1, inner.Calls);
    }

    [Fact]
    public async Task A_token_whose_refresh_time_has_passed_is_asked_for_again_and_one_whose_refresh_time_has_not_is_not()
    {
        var clock = new SettableTimeProvider(Start);
        var inner = new ScriptedCredential((number, _) => Token("token-" + number, TimeSpan.FromHours(1), refreshAfter: TimeSpan.FromMinutes(20)));
        var cache = new CachingCredential(inner, clock);
        await cache.GetTokenAsync(Context(), Cancel);

        clock.Advance(TimeSpan.FromMinutes(19));
        await cache.GetTokenAsync(Context(), Cancel);
        Assert.Equal(1, inner.Calls);

        clock.Advance(TimeSpan.FromMinutes(1));
        var refreshed = await cache.GetTokenAsync(Context(), Cancel);

        Assert.Equal(("token-2", 2), (refreshed.Token, inner.Calls));
    }

    [Fact]
    public async Task A_request_with_claims_always_goes_to_the_credential_and_its_token_replaces_the_cached_one()
    {
        var inner = Numbered(TimeSpan.FromHours(1));
        var cache = new CachingCredential(inner, new SettableTimeProvider(Start));
        var plain = await cache.GetTokenAsync(Context(), Cancel);

        var withClaims = await cache.GetTokenAsync(Context(claims: "{\"access_token\":{}}"), Cancel);
        var again = await cache.GetTokenAsync(Context(claims: "{\"access_token\":{}}"), Cancel);
        var afterwards = await cache.GetTokenAsync(Context(), Cancel);

        Assert.Equal(("token-1", "token-2", "token-3", "token-3"), (plain.Token, withClaims.Token, again.Token, afterwards.Token));
        Assert.Equal(3, inner.Calls);
        Assert.Equal("{\"access_token\":{}}", inner.Requests[1].Claims);
    }

    [Fact]
    public async Task A_request_with_empty_claims_is_not_a_request_with_claims()
    {
        var inner = Numbered(TimeSpan.FromHours(1));
        var cache = new CachingCredential(inner, new SettableTimeProvider(Start));
        await cache.GetTokenAsync(Context(), Cancel);

        await cache.GetTokenAsync(Context(claims: string.Empty), Cancel);

        Assert.Equal(1, inner.Calls);
    }

    [Fact]
    public async Task A_token_for_claims_that_arrives_while_a_plain_request_is_in_flight_is_not_overwritten_by_the_older_token()
    {
        var inner = new ScriptedCredential((number, context) => Token(string.IsNullOrEmpty(context.Claims) ? "plain-" + number : "claims-" + number, TimeSpan.FromHours(1)), gated: true);
        var cache = new CachingCredential(inner, new SettableTimeProvider(Start));
        var plain = cache.GetTokenAsync(Context(), Cancel).AsTask();
        await Finished(inner.FirstAsyncCall);

        var withClaims = await cache.GetTokenAsync(Context(claims: "c"), Cancel);
        inner.Release();
        var old = await Finished(plain);
        var afterwards = await cache.GetTokenAsync(Context(), Cancel);

        Assert.Equal(("claims-2", "plain-1", "claims-2"), (withClaims.Token, old.Token, afterwards.Token));
    }

    [Fact]
    public async Task Two_tenants_give_two_tokens_and_the_tenant_is_compared_ignoring_case()
    {
        var inner = Numbered(TimeSpan.FromHours(1));
        var cache = new CachingCredential(inner, new SettableTimeProvider(Start));

        var none = await cache.GetTokenAsync(Context(), Cancel);
        var one = await cache.GetTokenAsync(Context(tenantId: "tenant-one"), Cancel);
        var upper = await cache.GetTokenAsync(Context(tenantId: "TENANT-ONE"), Cancel);
        var two = await cache.GetTokenAsync(Context(tenantId: "tenant-two"), Cancel);
        var noneAgain = await cache.GetTokenAsync(Context(), Cancel);

        Assert.Equal(["token-1", "token-2", "token-2", "token-3", "token-1"], [none.Token, one.Token, upper.Token, two.Token, noneAgain.Token]);
        Assert.Equal(3, inner.Calls);
    }

    [Fact]
    public async Task Another_scope_and_the_CAE_flag_each_give_a_token_of_their_own()
    {
        var inner = Numbered(TimeSpan.FromHours(1));
        var cache = new CachingCredential(inner, new SettableTimeProvider(Start));

        var a = await cache.GetTokenAsync(Context("scope-a"), Cancel);
        var b = await cache.GetTokenAsync(Context("scope-b"), Cancel);
        var cae = await cache.GetTokenAsync(Context("scope-a", isCaeEnabled: true), Cancel);
        var aAgain = await cache.GetTokenAsync(Context("scope-a"), Cancel);
        var caeAgain = await cache.GetTokenAsync(Context("scope-a", isCaeEnabled: true), Cancel);

        Assert.Equal(["token-1", "token-2", "token-3", "token-1", "token-3"], [a.Token, b.Token, cae.Token, aAgain.Token, caeAgain.Token]);
        Assert.Equal(3, inner.Calls);
    }

    [Fact]
    public async Task A_request_for_a_proof_of_possession_token_is_never_read_from_or_written_to_the_cache()
    {
        var inner = Numbered(TimeSpan.FromHours(1));
        var cache = new CachingCredential(inner, new SettableTimeProvider(Start));
        var bound = new TokenRequestContext(["scope-a"], isProofOfPossessionEnabled: true);

        var first = await cache.GetTokenAsync(bound, Cancel);
        var second = await cache.GetTokenAsync(bound, Cancel);
        var plain = await cache.GetTokenAsync(Context(), Cancel);
        var plainAgain = await cache.GetTokenAsync(Context(), Cancel);

        Assert.Equal(["token-1", "token-2", "token-3", "token-3"], [first.Token, second.Token, plain.Token, plainAgain.Token]);
        Assert.Equal(3, inner.Calls);
    }

    [Fact]
    public async Task Ten_concurrent_callers_cause_one_request_and_all_get_its_token()
    {
        var inner = Numbered(TimeSpan.FromHours(1), gated: true);
        var cache = new CachingCredential(inner, new SettableTimeProvider(Start));

        // Every call returns before the request ends, so all ten have joined it when it is released.
        var callers = Enumerable.Range(0, 10).Select(_ => cache.GetTokenAsync(Context(), Cancel).AsTask()).ToArray();
        Assert.All(callers, caller => Assert.False(caller.IsCompleted));
        inner.Release();
        var tokens = await Finished(Task.WhenAll(callers));

        Assert.All(tokens, token => Assert.Equal("token-1", token.Token));
        Assert.Equal(1, inner.Calls);
    }

    [Fact]
    public async Task The_shared_request_is_not_tied_to_the_token_of_any_caller()
    {
        var inner = Numbered(TimeSpan.FromHours(1));
        var cache = new CachingCredential(inner, new SettableTimeProvider(Start));
        using var source = new CancellationTokenSource();

        await cache.GetTokenAsync(Context(), source.Token);

        Assert.Equal([false], inner.CancellableTokens);
    }

    [Fact]
    public async Task A_failure_is_thrown_to_every_caller_that_shared_the_request_and_is_not_kept()
    {
        var failure = new IOException("the credential failed");
        var inner = new ScriptedCredential((number, _) => number == 1 ? throw failure : Token("token-" + number, TimeSpan.FromHours(1)), gated: true);
        var cache = new CachingCredential(inner, new SettableTimeProvider(Start));
        var callers = Enumerable.Range(0, 3).Select(_ => cache.GetTokenAsync(Context(), Cancel).AsTask()).ToArray();
        inner.Release();

        foreach (var caller in callers)
        {
            var thrown = await Assert.ThrowsAsync<IOException>(() => Finished(caller));
            Assert.Same(failure, thrown);
        }

        Assert.Equal(1, inner.Calls);

        var next = await cache.GetTokenAsync(Context(), Cancel);

        Assert.Equal(("token-2", 2), (next.Token, inner.Calls));
    }

    [Fact]
    public async Task A_failure_of_the_synchronous_method_is_thrown_as_it_is_and_not_kept()
    {
        var failure = new IOException("the credential failed");
        var inner = new ScriptedCredential((number, _) => number == 1 ? throw failure : Token("token-" + number, TimeSpan.FromHours(1)));
        var cache = new CachingCredential(inner, new SettableTimeProvider(Start));

        var thrown = Assert.Throws<IOException>(() => cache.GetToken(Context(), Cancel));
        var next = cache.GetToken(Context(), Cancel);
        var cached = await cache.GetTokenAsync(Context(), Cancel);

        Assert.Same(failure, thrown);
        Assert.Equal(("token-2", "token-2", 2), (next.Token, cached.Token, inner.Calls));
    }

    [Fact]
    public async Task A_caller_whose_token_is_cancelled_stops_waiting_while_another_caller_still_gets_the_token()
    {
        var inner = Numbered(TimeSpan.FromHours(1), gated: true);
        var cache = new CachingCredential(inner, new SettableTimeProvider(Start));
        using var impatient = new CancellationTokenSource();
        var first = cache.GetTokenAsync(Context(), impatient.Token).AsTask();
        var second = cache.GetTokenAsync(Context(), Cancel).AsTask();

        await impatient.CancelAsync();

        // The first caller stops waiting at once, although the request is in flight.
        var stopped = await Record.ExceptionAsync(() => first.WaitAsync(TimeSpan.FromSeconds(30), Cancel));
        Assert.IsAssignableFrom<OperationCanceledException>(stopped);
        Assert.False(second.IsCompleted);

        inner.Release();
        var token = await Finished(second);

        Assert.Equal(("token-1", 1), (token.Token, inner.Calls));
    }

    [Fact]
    public async Task A_caller_that_cancelled_before_the_call_gets_a_cancellation_and_the_credential_is_not_asked()
    {
        var inner = Numbered(TimeSpan.FromHours(1));
        var cache = new CachingCredential(inner, new SettableTimeProvider(Start));
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cache.GetTokenAsync(Context(), cancelled.Token).AsTask());
        Assert.ThrowsAny<OperationCanceledException>(() => cache.GetToken(Context(), cancelled.Token));

        Assert.Equal(0, inner.Calls);
    }

    [Fact]
    public async Task A_request_that_a_caller_gave_up_on_still_fills_the_cache_for_the_next_caller()
    {
        var inner = Numbered(TimeSpan.FromHours(1), gated: true);
        var cache = new CachingCredential(inner, new SettableTimeProvider(Start));
        using var impatient = new CancellationTokenSource();
        var first = cache.GetTokenAsync(Context(), impatient.Token).AsTask();
        await impatient.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first.WaitAsync(TimeSpan.FromSeconds(30), Cancel));

        inner.Release();
        var next = await cache.GetTokenAsync(Context(), Cancel);

        Assert.Equal(("token-1", 1), (next.Token, inner.Calls));
    }

    [Fact]
    public async Task The_synchronous_method_reads_and_writes_the_same_cache_as_the_asynchronous_one()
    {
        var inner = Numbered(TimeSpan.FromHours(1));
        var cache = new CachingCredential(inner, new SettableTimeProvider(Start));

        var written = cache.GetToken(Context("sync-first"), Cancel);
        var read = await cache.GetTokenAsync(Context("sync-first"), Cancel);
        var asyncWritten = await cache.GetTokenAsync(Context("async-first"), Cancel);
        var asyncRead = cache.GetToken(Context("async-first"), Cancel);

        Assert.Equal(["token-1", "token-1", "token-2", "token-2"], [written.Token, read.Token, asyncWritten.Token, asyncRead.Token]);
        Assert.Equal(2, inner.Calls);
    }

    [Fact]
    public void The_synchronous_method_asks_again_for_a_token_that_expires_in_nine_minutes_and_for_a_request_with_claims()
    {
        var inner = Numbered(TimeSpan.FromMinutes(9));
        var cache = new CachingCredential(inner, new SettableTimeProvider(Start));

        cache.GetToken(Context(), Cancel);
        cache.GetToken(Context(), Cancel);
        var longLived = new CachingCredential(Numbered(TimeSpan.FromHours(1)), new SettableTimeProvider(Start));
        longLived.GetToken(Context(), Cancel);
        var withClaims = longLived.GetToken(Context(claims: "c"), Cancel);

        Assert.Equal(2, inner.Calls);
        Assert.Equal("token-2", withClaims.Token);
    }

    [Fact]
    public async Task The_synchronous_method_does_not_wait_for_a_request_that_is_in_flight()
    {
        var inner = Numbered(TimeSpan.FromHours(1), gated: true);
        var cache = new CachingCredential(inner, new SettableTimeProvider(Start));
        var inFlight = cache.GetTokenAsync(Context(), Cancel).AsTask();
        await Finished(inner.FirstAsyncCall);

        // The gate is closed. A call that waited for the request in flight would never return.
        var token = cache.GetToken(Context(), Cancel);

        Assert.Equal(("token-2", 2), (token.Token, inner.Calls));
        Assert.False(inFlight.IsCompleted);
        inner.Release();
        await Finished(inFlight);
    }

    [Fact]
    public async Task The_request_to_the_credential_is_started_on_the_thread_pool_and_not_in_the_synchronization_context_of_the_caller()
    {
        var seen = new List<SynchronizationContext?>();
        var inner = new ScriptedCredential((number, _) =>
        {
            lock (seen)
            {
                seen.Add(SynchronizationContext.Current);
            }

            return Token("token-" + number, TimeSpan.FromHours(1));
        });
        var cache = new CachingCredential(inner, new SettableTimeProvider(Start));
        var previous = SynchronizationContext.Current;
        Task<AccessToken> call;
        SynchronizationContext.SetSynchronizationContext(new SynchronizationContext());
        try
        {
            // The credential starts to run inside this call, with the context of the caller current, unless the cache moved it to the thread pool.
            call = cache.GetTokenAsync(Context(), Cancel).AsTask();
        }
        finally
        {
            SynchronizationContext.SetSynchronizationContext(previous);
        }

        await Finished(call);

        Assert.Equal([null], seen);
    }

    [Fact]
    public async Task What_the_credential_throws_is_not_changed_and_what_the_cache_throws_has_no_token_in_it()
    {
        var failure = new InvalidOperationException("credential failure");
        var inner = new ScriptedCredential((number, _) => number == 1 ? Token("secret-token-text", TimeSpan.FromHours(1)) : throw failure);
        var cache = new CachingCredential(inner, new SettableTimeProvider(Start));
        await cache.GetTokenAsync(Context(), Cancel);
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();

        var thrown = Assert.Throws<InvalidOperationException>(() => cache.GetToken(Context("other"), Cancel));
        var cancellation = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cache.GetTokenAsync(Context(), cancelled.Token).AsTask());

        Assert.Same(failure, thrown);
        Assert.DoesNotContain("secret-token-text", cancellation.ToString(), StringComparison.Ordinal);
    }

    // The synchronous method, with claims: the token that comes back replaces the cached one of the key, so the request after it (without claims) gets that token and not the older one.
    [Fact]
    public void A_synchronous_request_with_claims_replaces_the_cached_token()
    {
        var inner = Numbered(TimeSpan.FromHours(1));
        var cache = new CachingCredential(inner, new SettableTimeProvider(Start));

        cache.GetToken(Context(), Cancel);
        cache.GetToken(Context(claims: "c"), Cancel);
        var after = cache.GetToken(Context(), Cancel);

        Assert.Equal(("token-2", 2), (after.Token, inner.Calls));
    }

    // The synchronous method, proof of possession: such a token is bound to one request, so it is never read from the cache and never written to it.
    [Fact]
    public void A_synchronous_proof_of_possession_request_is_never_cached()
    {
        var inner = Numbered(TimeSpan.FromHours(1));
        var cache = new CachingCredential(inner, new SettableTimeProvider(Start));
        var bound = new TokenRequestContext(["scope-a"], isProofOfPossessionEnabled: true);

        cache.GetToken(bound, Cancel);
        var second = cache.GetToken(bound, Cancel);

        Assert.Equal(("token-2", 2), (second.Token, inner.Calls));
    }

    // The scopes are joined with a space in the key: two lists that would join to the same text without a separator are two keys.
    [Fact]
    public void Two_scope_lists_that_join_to_the_same_text_without_a_separator_are_two_keys()
    {
        var inner = Numbered(TimeSpan.FromHours(1));
        var cache = new CachingCredential(inner, new SettableTimeProvider(Start));

        cache.GetToken(new TokenRequestContext(["ab"]), Cancel);
        var other = cache.GetToken(new TokenRequestContext(["a", "b"]), Cancel);

        Assert.Equal(("token-2", 2), (other.Token, inner.Calls));
    }

    // GAP: the synchronous method with claims replaces the cache like the asynchronous one: an older token of a plain request that was in flight does not overwrite it.
    [Fact]
    public async Task A_synchronous_token_for_claims_is_not_overwritten_by_the_older_token_of_a_plain_request_in_flight()
    {
        var inner = new ScriptedCredential((number, context) => Token(string.IsNullOrEmpty(context.Claims) ? "plain-" + number : "claims-" + number, TimeSpan.FromHours(1)), gated: true);
        var cache = new CachingCredential(inner, new SettableTimeProvider(Start));
        var plain = cache.GetTokenAsync(Context(), Cancel).AsTask();
        await Finished(inner.FirstAsyncCall);

        var withClaims = cache.GetToken(Context(claims: "c"), Cancel);
        inner.Release();
        var old = await Finished(plain);
        var afterwards = cache.GetToken(Context(), Cancel);

        Assert.Equal(("claims-2", "plain-1", "claims-2"), (withClaims.Token, old.Token, afterwards.Token));
    }

    [Fact]
    public void The_constructor_refuses_null()
    {
        Assert.Throws<ArgumentNullException>(() => new CachingCredential(null!, TimeProvider.System));
        Assert.Throws<ArgumentNullException>(() => new CachingCredential(Numbered(TimeSpan.FromHours(1)), null!));
    }

    [Fact]
    public void The_minimum_lifetime_is_ten_minutes()
    {
        Assert.Equal(TimeSpan.FromMinutes(10), CachingCredential.MinimumRemainingLifetime);
    }
}

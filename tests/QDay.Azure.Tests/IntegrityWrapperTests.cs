// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Runtime.CompilerServices;
using System.Text.Json;

using Azure;

using Microsoft.Extensions.Logging.Abstractions;

using QDay.Azure.Internal;
using QDay.Core.Model;
using QDay.Core.Scanning;

using static QDay.Azure.Tests.EngineTestHelpers;

namespace QDay.Azure.Tests;

/// <summary>
/// Section 19.3 and 19.6: <c>FindIntegrity</c>, <c>TryMapOwnCall</c>, and the proof that a refusal of the guard that something wrapped leaves the reader and the facade as the
/// refusal itself and never becomes a skipped entry.
/// </summary>
public class IntegrityWrapperTests
{
    private static readonly ReadOnlyGuardException Refusal = new("refused");

    public static TheoryData<string> Wrappers() => new() { "request failed", "two levels", "aggregate in an invalid operation", "aggregate in the middle", "aggregate last" };

    private static Exception Wrap(string wrapper, ReadOnlyGuardException refusal) => wrapper switch
    {
        "request failed" => new RequestFailedException(0, "The request failed.", null, refusal),
        "two levels" => new InvalidOperationException("outer", new RequestFailedException(0, "The request failed.", null, refusal)),
        "aggregate in an invalid operation" => new InvalidOperationException("outer", new AggregateException(new IOException("first"), refusal)),
        "aggregate in the middle" => new AggregateException(new IOException("first"), refusal, new TimeoutException("third")),
        _ => new AggregateException(new IOException("first"), new TimeoutException("second"), new AggregateException(new JsonException("x"), refusal)),
    };

    private static bool IsMainList(RecordedRequest request) => CertificateFixtures.IsListOf(request, CertificateFixtures.MainHost);

    private static Task<VaultReadResult> ReadAsync(AzureTestHarness harness) =>
        new KeyVaultCertificateReader(harness.CreateClients()).ReadAsync(CertificateFixtures.MainVault(), NullLogger.Instance, TestContext.Current.CancellationToken);

    [Theory]
    [MemberData(nameof(Wrappers))]
    public void FindIntegrity_finds_the_refusal_however_it_is_wrapped(string wrapper)
    {
        Assert.Same(Refusal, AzureErrors.FindIntegrity(Wrap(wrapper, Refusal)));
    }

    [Fact]
    public void FindIntegrity_finds_the_exception_itself_and_none_in_an_ordinary_exception()
    {
        Assert.Same(Refusal, AzureErrors.FindIntegrity(Refusal));
        Assert.Null(AzureErrors.FindIntegrity(new IOException("x", new TimeoutException("y"))));
        Assert.Null(AzureErrors.FindIntegrity(new AggregateException(new IOException("x"), new TimeoutException("y"))));
    }

    [Fact]
    public void FindIntegrity_looks_into_every_entry_of_an_aggregate_and_not_only_the_first()
    {
        var aggregate = new AggregateException(new IOException("a"), new IOException("b"), new IOException("c", Refusal));

        Assert.Same(Refusal, AzureErrors.FindIntegrity(aggregate));
    }

    [Fact]
    public void FindIntegrity_gives_the_first_of_two_refusals_in_order()
    {
        var other = new ReadOnlyGuardException("other");

        Assert.Same(Refusal, AzureErrors.FindIntegrity(new AggregateException(Refusal, other)));
        Assert.Same(other, AzureErrors.FindIntegrity(new AggregateException(other, Refusal)));
    }

    [Fact]
    public void FindIntegrity_rejects_null()
    {
        Assert.Throws<ArgumentNullException>(() => AzureErrors.FindIntegrity(null!));
    }

    [Fact]
    public void A_wrapped_refusal_is_a_wrapped_integrity_failure_and_the_refusal_itself_is_not()
    {
        Assert.True(AzureErrors.IsWrappedIntegrityFailure(new InvalidOperationException("x", Refusal)));
        Assert.True(AzureErrors.IsWrappedIntegrityFailure(new AggregateException(Refusal)));
        Assert.False(AzureErrors.IsWrappedIntegrityFailure(Refusal));
        Assert.False(AzureErrors.IsWrappedIntegrityFailure(new IOException("x")));
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowAtItsOrigin() => throw new ReadOnlyGuardException("refused at its origin");

    [Fact]
    public void ThrowIntegrityFailure_throws_the_refusal_and_keeps_the_stack_of_where_it_was_thrown()
    {
        ReadOnlyGuardException? refusal = null;
        try
        {
            ThrowAtItsOrigin();
        }
        catch (ReadOnlyGuardException caught)
        {
            refusal = caught;
        }

        var thrown = Assert.Throws<ReadOnlyGuardException>(() => AzureErrors.ThrowIntegrityFailure(new InvalidOperationException("x", refusal)));

        Assert.Same(refusal, thrown);
        Assert.Contains(nameof(ThrowAtItsOrigin), thrown.StackTrace, StringComparison.Ordinal);
    }

    [Fact]
    public void ThrowIntegrityFailure_throws_the_exception_itself_when_there_is_no_refusal_in_it()
    {
        var plain = new IOException("x");

        Assert.Same(plain, Assert.Throws<IOException>(() => AzureErrors.ThrowIntegrityFailure(plain)));
    }

    // 19.3: TryMapOwnCall is for a call that the provider makes itself: of the unreadable kinds only InvalidDataException is an unreadable answer; the others are bugs.
    [Fact]
    public void TryMapOwnCall_maps_an_invalid_data_exception_to_unreadable_response()
    {
        Assert.True(AzureErrors.TryMapOwnCall(new InvalidDataException("x"), out var reason, out var code));
        Assert.Equal((SkipReason.Error, "UnreadableResponse"), (reason, code));
        Assert.True(AzureErrors.TryMap(new InvalidDataException("x"), out reason, out code));
        Assert.Equal((SkipReason.Error, "UnreadableResponse"), (reason, code));
    }

    public static TheoryData<Exception> BugKinds() => new()
    {
        new InvalidOperationException("x"),
        new ArgumentException("x"),
        new KeyNotFoundException("x"),
        new JsonException("x"),
        new FormatException("x"),
        new InvalidCastException("x"),
    };

    [Theory]
    [MemberData(nameof(BugKinds))]
    public void TryMapOwnCall_does_not_map_the_other_unreadable_kinds_but_TryMap_does(Exception exception)
    {
        Assert.False(AzureErrors.TryMapOwnCall(exception, out _, out _));
        Assert.True(AzureErrors.TryMap(exception, out var reason, out var code));
        Assert.Equal((SkipReason.Error, "UnreadableResponse"), (reason, code));
    }

    [Fact]
    public void TryMapOwnCall_maps_the_service_failures_and_cancellations_like_TryMap()
    {
        Assert.True(AzureErrors.TryMapOwnCall(new OperationCanceledException(), out var reason, out _));
        Assert.Equal(SkipReason.Unreachable, reason);
        Assert.True(AzureErrors.TryMapOwnCall(new RequestFailedException(403, "no", "AuthorizationFailed", null), out reason, out var code));
        Assert.Equal((SkipReason.Forbidden, "AuthorizationFailed"), (reason, code));
    }

    [Fact]
    public void TryMapOwnCall_never_maps_an_integrity_failure_not_even_a_wrapped_one()
    {
        Assert.False(AzureErrors.TryMapOwnCall(Refusal, out _, out _));
        Assert.False(AzureErrors.TryMapOwnCall(new InvalidDataException("x", Refusal), out _, out _));
        Assert.False(AzureErrors.TryMap(new RequestFailedException(0, "x", null, Refusal), out _, out _));
    }

    [Fact]
    public void An_aggregate_that_holds_a_refusal_is_not_mapped_in_any_position()
    {
        Assert.False(AzureErrors.TryMap(new AggregateException(new IOException("a"), Refusal), out _, out _));
        Assert.False(AzureErrors.TryMap(new AggregateException(Refusal, new IOException("a")), out _, out _));
        Assert.False(AzureErrors.IsUnreadableAnswer(new AggregateException(new InvalidDataException("a"), new InvalidOperationException("b", Refusal))));
    }

    // 19.6: the reader.

    [Theory]
    [MemberData(nameof(Wrappers))]
    public async Task The_reader_throws_the_refusal_itself_when_the_certificate_list_throws_a_wrapped_one(string wrapper)
    {
        using var harness = new AzureTestHarness();
        var refusal = new ReadOnlyGuardException("refused");
        harness.Handler.Override(IsMainList, _ => throw Wrap(wrapper, refusal));

        var thrown = await Assert.ThrowsAsync<ReadOnlyGuardException>(() => ReadAsync(harness));

        Assert.Same(refusal, thrown);
    }

    [Theory]
    [MemberData(nameof(Wrappers))]
    public async Task The_reader_throws_the_refusal_itself_when_the_read_of_a_certificate_throws_a_wrapped_one(string wrapper)
    {
        using var harness = new AzureTestHarness();
        var refusal = new ReadOnlyGuardException("refused");
        var first = CertificateFixtures.MainNames()[0];
        harness.Handler.Override(request => CertificateFixtures.IsGetOf(request, first), _ => throw Wrap(wrapper, refusal));

        var thrown = await Assert.ThrowsAsync<ReadOnlyGuardException>(() => ReadAsync(harness));

        Assert.Same(refusal, thrown);
    }

    [Fact]
    public async Task A_wrapped_exception_without_a_refusal_in_the_list_is_still_a_skipped_entry()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsMainList, _ => throw new RequestFailedException(0, "The request failed.", null, new IOException("x")));

        var result = await ReadAsync(harness);

        Assert.False(result.Completed);
        Assert.Single(result.Skipped);
    }

    // 19.6: the facade, through the Resource Graph listing.
    [Theory]
    [MemberData(nameof(Wrappers))]
    public async Task The_facade_listing_throws_the_refusal_itself_when_the_graph_query_throws_a_wrapped_one(string wrapper)
    {
        using var harness = new AzureTestHarness();
        var refusal = new ReadOnlyGuardException("refused");
        harness.Handler.Override(IsVaultQuery, _ => throw Wrap(wrapper, refusal));
        var scanner = harness.CreateScanner();

        var thrown = await Assert.ThrowsAsync<ReadOnlyGuardException>(
            async () => await scanner.GetKeyVaultsAsync(Subscription, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken));

        Assert.Same(refusal, thrown);
    }
}

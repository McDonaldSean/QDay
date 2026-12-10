// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Text.Json;

using Azure;

using QDay.Azure.Internal;
using QDay.Core.Model;
using QDay.Core.Scanning;

namespace QDay.Azure.Tests;

/// <summary>Section 17.1: an answer that cannot be read is a skipped entry (or a fixed-text <see cref="InvalidDataException"/>), never a crash and never a bug that is hidden.</summary>
public class UnreadableAnswerTests
{
    private const string Marker = "SECRET-BODY-MARKER";

    private static bool IsGraph(RecordedRequest request) => request.Method == "POST" && request.Url.AbsolutePath == "/providers/Microsoft.ResourceGraph/resources";

    private static bool IsTenantList(RecordedRequest request) => request.Method == "GET" && request.Url.AbsolutePath == "/tenants";

    public static TheoryData<Exception> UnreadableExceptions() => new()
    {
        new JsonException("x"),
        new FormatException("x"),
        new UriFormatException("x"),
        new InvalidDataException("x"),
        new InvalidCastException("x"),
        new KeyNotFoundException("x"),
        new ArgumentException("x"),
        new ArgumentNullException("x"),
        new ArgumentOutOfRangeException("x"),
        new InvalidOperationException("x"),
    };

    public static TheoryData<Exception> NotUnreadableExceptions() => new()
    {
        new ObjectDisposedException("x"),
        TestFailures.NullReference(),
        new NotSupportedException("x"),
        new NotImplementedException("x"),
        new IOException("x"),
        new HttpRequestException("x"),
        new TimeoutException("x"),
        new OperationCanceledException("x"),
        new RequestFailedException(500, "x"),
        new AggregateException(new JsonException("x")),
    };

    // An exception that wraps the guard's, at any depth and in any wrapper.
    public static TheoryData<Exception> WrappersOfTheGuard() => new()
    {
        new InvalidOperationException("outer", new ReadOnlyGuardException("refused")),
        new InvalidOperationException("outer", new InvalidOperationException("middle", new ReadOnlyGuardException("refused"))),
        new JsonException("outer", new ReadOnlyGuardException("refused")),
        new ArgumentException("outer", new ReadOnlyGuardException("refused")),
        new FormatException("outer", new ScanIntegrityException("plain")),
        new InvalidDataException("outer", new ReadOnlyGuardException("refused")),
        new ReadOnlyGuardException("itself"),
        new ScanIntegrityException("plain"),
        new InvalidOperationException("outer", new AggregateException(new ReadOnlyGuardException("refused"))),
    };

    [Theory]
    [MemberData(nameof(UnreadableExceptions))]
    public void Each_listed_type_is_an_unreadable_answer(Exception exception)
    {
        Assert.True(AzureErrors.IsUnreadableAnswer(exception), exception.GetType().Name);
    }

    [Theory]
    [MemberData(nameof(NotUnreadableExceptions))]
    public void Anything_else_is_not_an_unreadable_answer(Exception exception)
    {
        Assert.False(AzureErrors.IsUnreadableAnswer(exception), exception.GetType().Name);
    }

    [Theory]
    [MemberData(nameof(WrappersOfTheGuard))]
    public void An_exception_with_a_scan_integrity_exception_anywhere_in_its_chain_is_never_an_unreadable_answer(Exception exception)
    {
        Assert.False(AzureErrors.IsUnreadableAnswer(exception), exception.GetType().Name);
        Assert.False(AzureErrors.TryMap(exception, CancellationToken.None, out var reason, out var code), exception.GetType().Name);
        Assert.Equal(SkipReason.Unknown, reason);
        Assert.Empty(code);
    }

    [Fact]
    public void An_object_disposed_exception_is_an_invalid_operation_but_is_not_an_unreadable_answer()
    {
        Assert.IsAssignableFrom<InvalidOperationException>(new ObjectDisposedException("x"));
        Assert.False(AzureErrors.IsUnreadableAnswer(new ObjectDisposedException("x")));
        Assert.False(AzureErrors.TryMap(new ObjectDisposedException("x"), CancellationToken.None, out _, out _));
    }

    [Fact]
    public void A_null_exception_is_refused()
    {
        Assert.Throws<ArgumentNullException>(() => AzureErrors.IsUnreadableAnswer(null!));
    }

    [Theory]
    [MemberData(nameof(UnreadableExceptions))]
    public void An_unreadable_answer_is_mapped_to_an_error_with_a_fixed_code(Exception exception)
    {
        Assert.True(AzureErrors.TryMap(exception, CancellationToken.None, out var reason, out var code), exception.GetType().Name);

        Assert.Equal((SkipReason.Error, "UnreadableResponse"), (reason, code));
    }

    [Fact]
    public void The_message_of_an_unreadable_answer_never_reaches_the_code()
    {
        Assert.True(AzureErrors.TryMap(new JsonException(Marker + " 33333333-3333-3333-3333-333333333333"), CancellationToken.None, out _, out var code));

        Assert.Equal("UnreadableResponse", code);
    }

    [Fact]
    public void An_unreadable_answer_inside_an_aggregate_is_mapped_by_its_last_inner_exception()
    {
        var aggregate = new AggregateException(new RequestFailedException(429, "first"), new JsonException("last"));

        Assert.True(AzureErrors.TryMap(aggregate, CancellationToken.None, out var reason, out var code));
        Assert.Equal((SkipReason.Error, "UnreadableResponse"), (reason, code));
    }

    [Fact]
    public void A_bug_is_still_not_mapped_and_neither_is_a_wrapper_of_the_guard()
    {
        var wrapper = new InvalidOperationException("outer", new ReadOnlyGuardException("refused"));

        Assert.False(AzureErrors.TryMap(TestFailures.NullReference(), CancellationToken.None, out _, out _));
        Assert.False(AzureErrors.TryMap(wrapper, CancellationToken.None, out _, out _));
        Assert.False(AzureErrors.TryMap(new AggregateException(wrapper), CancellationToken.None, out _, out _));
    }

    [Fact]
    public void A_cancellation_of_the_caller_is_still_not_mapped()
    {
        using var source = new CancellationTokenSource();
        source.Cancel();

        Assert.False(AzureErrors.TryMap(new OperationCanceledException(source.Token), source.Token, out _, out _));
    }

    // The Resource Graph client: the SDK's exception can quote the body, so it is replaced by one with a fixed text and no inner exception.

    private static ResourceGraphClient CreateClient(AzureTestHarness harness) => new(new TenantCache(harness.CreateClients().ArmClient), null);

    [Theory]
    [InlineData("<html>" + Marker + "</html>")]
    [InlineData("[\"" + Marker + "\"]")]
    [InlineData("{\"totalRecords\":\"" + Marker + "\",\"count\":1,\"data\":[]}")]
    [InlineData("\"" + Marker + "\"")]
    public async Task A_resource_graph_answer_that_cannot_be_read_is_an_invalid_data_exception_with_nothing_of_the_body(string body)
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsGraph, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, body));

        var exception = await Assert.ThrowsAsync<InvalidDataException>(() =>
            CreateClient(harness).QueryAsync(ResourceGraphQueries.Vaults, [CertificateFixtures.SubscriptionId], TestContext.Current.CancellationToken));

        Assert.Equal("Resource Manager answered with data that could not be read.", exception.Message);
        Assert.Null(exception.InnerException);
        Assert.DoesNotContain(Marker, exception.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_tenant_list_that_cannot_be_read_is_an_invalid_data_exception_with_nothing_of_the_body()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsTenantList, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "<html>" + Marker + "</html>"));

        var exception = await Assert.ThrowsAsync<InvalidDataException>(() =>
            CreateClient(harness).QueryAsync(ResourceGraphQueries.Vaults, [CertificateFixtures.SubscriptionId], TestContext.Current.CancellationToken));

        Assert.Equal("Resource Manager answered with data that could not be read.", exception.Message);
        Assert.Null(exception.InnerException);
        Assert.DoesNotContain(Marker, exception.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_service_failure_of_the_query_is_still_the_sdk_exception()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsGraph, _ => CertificateFixtures.ServiceError(HttpStatusCode.Forbidden, "Forbidden"));

        var exception = await Assert.ThrowsAsync<RequestFailedException>(() =>
            CreateClient(harness).QueryAsync(ResourceGraphQueries.Vaults, [CertificateFixtures.SubscriptionId], TestContext.Current.CancellationToken));

        Assert.Equal(403, exception.Status);
    }

    [Fact]
    public async Task An_empty_tenant_list_keeps_its_own_message()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsTenantList, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{\"value\":[]}"));

        var exception = await Assert.ThrowsAsync<InvalidDataException>(() =>
            CreateClient(harness).QueryAsync(ResourceGraphQueries.Vaults, [CertificateFixtures.SubscriptionId], TestContext.Current.CancellationToken));

        Assert.Contains("no tenant", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_cancellation_of_the_caller_is_not_replaced()
    {
        using var harness = new AzureTestHarness();
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            CreateClient(harness).QueryAsync(ResourceGraphQueries.Vaults, [CertificateFixtures.SubscriptionId], cancelled.Token));
    }

    // The scanner: GetKeyVaultsAsync.

    [Fact]
    public async Task A_listing_with_a_body_that_is_not_json_throws_an_invalid_data_exception_with_nothing_of_the_body()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsGraph, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "<html>" + Marker + "</html>"));
        var scanner = harness.CreateScanner();

        var exception = await Assert.ThrowsAsync<InvalidDataException>(async () =>
            await scanner.GetKeyVaultsAsync(CertificateFixtures.SubscriptionId, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken));

        Assert.Equal("Resource Manager answered with data that could not be read.", exception.Message);
        Assert.Null(exception.InnerException);
        Assert.DoesNotContain(Marker, exception.ToString(), StringComparison.Ordinal);
    }
}

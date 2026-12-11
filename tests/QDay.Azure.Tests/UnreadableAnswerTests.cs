// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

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
        Assert.False(AzureErrors.TryMap(exception, out var reason, out var code), exception.GetType().Name);
        Assert.Equal(SkipReason.Unknown, reason);
        Assert.Empty(code);
    }

    [Fact]
    public void An_object_disposed_exception_is_an_invalid_operation_but_is_not_an_unreadable_answer()
    {
        Assert.IsAssignableFrom<InvalidOperationException>(new ObjectDisposedException("x"));
        Assert.False(AzureErrors.IsUnreadableAnswer(new ObjectDisposedException("x")));
        Assert.False(AzureErrors.TryMap(new ObjectDisposedException("x"), out _, out _));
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
        Assert.True(AzureErrors.TryMap(exception, out var reason, out var code), exception.GetType().Name);

        Assert.Equal((SkipReason.Error, "UnreadableResponse"), (reason, code));
    }

    [Fact]
    public void The_message_of_an_unreadable_answer_never_reaches_the_code()
    {
        Assert.True(AzureErrors.TryMap(new JsonException(Marker + " 33333333-3333-3333-3333-333333333333"), out _, out var code));

        Assert.Equal("UnreadableResponse", code);
    }

    [Fact]
    public void An_unreadable_answer_inside_an_aggregate_is_mapped_by_its_last_inner_exception()
    {
        var aggregate = new AggregateException(new RequestFailedException(429, "first"), new JsonException("last"));

        Assert.True(AzureErrors.TryMap(aggregate, out var reason, out var code));
        Assert.Equal((SkipReason.Error, "UnreadableResponse"), (reason, code));
    }

    [Fact]
    public void A_bug_is_still_not_mapped_and_neither_is_a_wrapper_of_the_guard()
    {
        var wrapper = new InvalidOperationException("outer", new ReadOnlyGuardException("refused"));

        Assert.False(AzureErrors.TryMap(TestFailures.NullReference(), out _, out _));
        Assert.False(AzureErrors.TryMap(wrapper, out _, out _));
        Assert.False(AzureErrors.TryMap(new AggregateException(wrapper), out _, out _));
    }

    [Fact]
    public void A_cancellation_is_mapped_as_a_timeout_because_the_caller_decides_who_cancelled()
    {
        using var source = new CancellationTokenSource();
        source.Cancel();

        Assert.True(AzureErrors.TryMap(new OperationCanceledException(source.Token), out var reason, out var code));
        Assert.Equal((SkipReason.Unreachable, "Timeout"), (reason, code));
    }
}

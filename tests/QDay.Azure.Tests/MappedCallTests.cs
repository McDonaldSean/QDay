// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Azure.Internal;
using QDay.Core.Model;

namespace QDay.Azure.Tests;

public class MappedCallTests
{
    [Fact]
    public async Task The_value_of_a_call_that_succeeds_is_returned_with_no_failure()
    {
        var result = await MappedCall.RunAsync(() => Task.FromResult(42), ownCall: false, TestContext.Current.CancellationToken);

        Assert.Equal(42, result.Value);
        Assert.Null(result.Failure);
    }

    [Fact]
    public async Task A_403_comes_back_as_the_failure_that_AzureErrors_gives_it()
    {
        var exception = KeyVaultTestData.Failure(403, "ForbiddenByRbac");
        Assert.True(AzureErrors.TryMap(exception, out var reason, out var code));

        var result = await MappedCall.RunAsync<int>(() => throw exception, ownCall: false, TestContext.Current.CancellationToken);

        Assert.Equal(new CallFailure(reason, code), result.Failure);
        Assert.Equal(new CallFailure(SkipReason.Forbidden, "ForbiddenByRbac"), result.Failure);
    }

    [Fact]
    public async Task A_caller_that_cancelled_gets_the_cancellation_when_the_call_fails_with_a_known_failure()
    {
        using var source = new CancellationTokenSource();
        await source.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => MappedCall.RunAsync<int>(() => throw KeyVaultTestData.Failure(403), ownCall: false, source.Token));
    }

    [Fact]
    public async Task An_exception_that_AzureErrors_does_not_know_is_thrown_as_it_is()
    {
        var exception = new InvalidTimeZoneException("made-up");
        Assert.False(AzureErrors.TryMap(exception, out _, out _));
        Assert.False(AzureErrors.TryMapOwnCall(exception, out _, out _));

        var thrown = await Assert.ThrowsAsync<InvalidTimeZoneException>(
            () => MappedCall.RunAsync<int>(() => throw exception, ownCall: false, TestContext.Current.CancellationToken));

        Assert.Same(exception, thrown);
    }
}

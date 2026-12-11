// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Core;
using Azure.Identity;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>
/// Section 18.3: what the caller's credential throws is an authentication failure, not an answer of the service that cannot be read. The credential is called
/// from inside the SDK call, so without the wrapper its <see cref="InvalidOperationException"/> would be taken for a bad body. These tests also prove that both
/// real clients use the wrapper, which no test showed before.
/// </summary>
public class CredentialFailureTests
{
    private const string Message = "The credential failed to provide a token. See the inner exception.";

    public static TheoryData<Exception> UnreadableExceptions() => UnreadableAnswerTests.UnreadableExceptions();

    // Everything that is not on the list of 17.1 comes out of the wrapper as it went in: a failure of the credential's own, a cancellation, the network, and a bug.
    public static TheoryData<Exception> UnchangedExceptions() => new()
    {
        new AuthenticationFailedException("The credential could not sign in."),
        new AuthenticationFailedException("The credential could not sign in.", new InvalidOperationException("inner")),
        new CredentialUnavailableException("The credential is not available."),
        new OperationCanceledException("cancelled"),
        new TaskCanceledException("cancelled"),
        new HttpRequestException(HttpRequestError.ConnectionError, "No connection."),
        new IOException("io"),
        new TimeoutException("timeout"),
        new NotSupportedException("x"),
        new NotImplementedException("x"),
        new ObjectDisposedException("x"),
        TestFailures.NullReference(),
        new ReadOnlyGuardException("refused"),
        new InvalidOperationException("outer", new ReadOnlyGuardException("refused")),
        new AggregateException(new CustomFailure()),
    };

    private static AudienceCheckedCredential WrapperOf(TokenCredential inner) => AzureClientFactory.CreateKeyVaultCredential(inner, ResolvedEnvironment.Public);

    private static readonly TokenRequestContext VaultRequest = new(["https://vault.azure.net/.default"]);

    // 1. The wrapper, for each type on the list and for those that are not.

    [Theory]
    [MemberData(nameof(UnreadableExceptions))]
    public async Task An_exception_of_the_credential_that_looks_like_an_unreadable_answer_becomes_an_authentication_failure_with_the_original_inside_by_both_methods(Exception thrown)
    {
        var throwsAtTheCall = WrapperOf(new ThrowingCredential(thrown, throwSynchronously: true));
        var returnsAFaultedTask = WrapperOf(new ThrowingCredential(thrown, throwSynchronously: false));

        var sync = Assert.Throws<AuthenticationFailedException>(() => throwsAtTheCall.GetToken(VaultRequest, TestContext.Current.CancellationToken));
        var asyncAtTheCall = await Assert.ThrowsAsync<AuthenticationFailedException>(async () => await throwsAtTheCall.GetTokenAsync(VaultRequest, TestContext.Current.CancellationToken));
        var asyncFaulted = await Assert.ThrowsAsync<AuthenticationFailedException>(async () => await returnsAFaultedTask.GetTokenAsync(VaultRequest, TestContext.Current.CancellationToken));

        foreach (var exception in new[] { sync, asyncAtTheCall, asyncFaulted })
        {
            Assert.Equal(Message, exception.Message);
            Assert.Same(thrown, exception.InnerException);
        }
    }

    [Theory]
    [MemberData(nameof(UnchangedExceptions))]
    public async Task Anything_else_that_the_credential_throws_comes_out_of_the_wrapper_as_the_same_instance_by_both_methods(Exception thrown)
    {
        var throwsAtTheCall = WrapperOf(new ThrowingCredential(thrown, throwSynchronously: true));
        var returnsAFaultedTask = WrapperOf(new ThrowingCredential(thrown, throwSynchronously: false));

        var sync = Record.Exception(() => throwsAtTheCall.GetToken(VaultRequest, TestContext.Current.CancellationToken));
        var asyncAtTheCall = await Record.ExceptionAsync(async () => await throwsAtTheCall.GetTokenAsync(VaultRequest, TestContext.Current.CancellationToken));
        var asyncFaulted = await Record.ExceptionAsync(async () => await returnsAFaultedTask.GetTokenAsync(VaultRequest, TestContext.Current.CancellationToken));

        Assert.Same(thrown, sync);
        Assert.Same(thrown, asyncAtTheCall);
        Assert.Same(thrown, asyncFaulted);
    }

    [Fact]
    public async Task A_credential_that_works_is_passed_through_by_both_methods()
    {
        var inner = new FakeCredential();
        var wrapper = WrapperOf(inner);

        var sync = wrapper.GetToken(VaultRequest, TestContext.Current.CancellationToken);
        var async = await wrapper.GetTokenAsync(VaultRequest, TestContext.Current.CancellationToken);

        Assert.Equal("fake-token-for-tests", sync.Token);
        Assert.Equal("fake-token-for-tests", async.Token);
        Assert.Equal(2, inner.Requests.Count);
    }

    // An exception of a type of its own, which is not on the list of 17.1 and is not an integrity failure: the aggregate in the list above wraps one.
    private sealed class CustomFailure : Exception
    {
        public CustomFailure()
            : base("a custom failure")
        {
        }
    }
}

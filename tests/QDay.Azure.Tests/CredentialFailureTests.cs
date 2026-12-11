// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Core;
using Azure.Identity;

using QDay.Azure.Internal;
using QDay.Core.Model;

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

    // 2. Both real clients use the wrapper: a credential that throws an InvalidOperationException does not make the service's answer unreadable.

    [Theory]
    [MemberData(nameof(UnreadableExceptions))]
    public async Task A_credential_that_throws_what_looks_like_an_unreadable_answer_gives_one_skipped_vault_with_an_authentication_failure_through_the_key_vault_client(Exception thrown)
    {
        using var harness = new AzureTestHarness();
        var credential = new ThrowingCredential(thrown);
        var scanner = harness.CreateScanner(configureOptions: options => options.Credential = credential);

        var scan = await scanner.GetVulnerableCertificatesAsync(CertificateFixtures.MainVaultUri, cancellationToken: TestContext.Current.CancellationToken);

        Assert.False(scan.IsComplete);
        Assert.Equal(0, scan.CertificatesExamined);
        var skipped = Assert.Single(scan.Skipped);
        Assert.Equal((SkipReason.AuthenticationFailed, "AuthenticationFailedException", "Microsoft.KeyVault/vaults"), (skipped.Reason, skipped.ErrorCode, skipped.ResourceType));
        Assert.True(credential.Calls >= 1);
    }

    [Theory]
    [MemberData(nameof(UnreadableExceptions))]
    public async Task A_credential_that_throws_what_looks_like_an_unreadable_answer_makes_the_vault_listing_throw_an_authentication_failure_with_the_original_inside_through_the_resource_manager_client(Exception thrown)
    {
        using var harness = new AzureTestHarness();
        var credential = new ThrowingCredential(thrown);
        var scanner = harness.CreateScanner(configureOptions: options => options.Credential = credential);

        var exception = await Assert.ThrowsAsync<AuthenticationFailedException>(async () =>
            await scanner.GetKeyVaultsAsync(CertificateFixtures.SubscriptionId, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken));

        Assert.Same(thrown, exception.InnerException);
        Assert.DoesNotContain("could not be read", exception.Message, StringComparison.Ordinal);
        Assert.True(credential.Calls >= 1);
    }

    [Fact]
    public async Task A_credential_that_throws_a_NotSupportedException_surfaces_as_it_is_from_both_clients()
    {
        using var harness = new AzureTestHarness();
        var thrown = new NotSupportedException("The credential has a bug.");
        var scanner = harness.CreateScanner(configureOptions: options => options.Credential = new ThrowingCredential(thrown));

        var fromVault = await Assert.ThrowsAsync<NotSupportedException>(() => scanner.GetVulnerableCertificatesAsync(CertificateFixtures.MainVaultUri, cancellationToken: TestContext.Current.CancellationToken));
        var fromListing = await Assert.ThrowsAsync<NotSupportedException>(async () =>
            await scanner.GetKeyVaultsAsync(CertificateFixtures.SubscriptionId, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken));

        Assert.Same(thrown, fromVault);
        Assert.Same(thrown, fromListing);
    }

    // Section 20.6: what the documentation of GetVulnerableCertificatesAsync says. A network failure or a timeout of the credential is a skipped vault (Unreachable),
    // like the same failure of the service; it is not thrown as a bug.
    [Theory]
    [InlineData("IOException")]
    [InlineData("HttpRequestException")]
    [InlineData("TimeoutException")]
    public async Task A_credential_that_fails_with_a_network_failure_or_a_timeout_gives_a_skipped_vault_that_is_unreachable(string failure)
    {
        using var harness = new AzureTestHarness();
        Exception thrown = failure switch
        {
            "IOException" => new IOException("The connection was torn down."),
            "HttpRequestException" => new HttpRequestException(HttpRequestError.ConnectionError, "No connection."),
            _ => new TimeoutException("The credential timed out."),
        };
        var scanner = harness.CreateScanner(configureOptions: options => options.Credential = new ThrowingCredential(thrown));

        var scan = await scanner.GetVulnerableCertificatesAsync(CertificateFixtures.MainVaultUri, cancellationToken: TestContext.Current.CancellationToken);

        Assert.False(scan.IsComplete);
        var skipped = Assert.Single(scan.Skipped);
        Assert.Equal((SkipReason.Unreachable, "Microsoft.KeyVault/vaults"), (skipped.Reason, skipped.ResourceType));
    }

    [Fact]
    public async Task A_credential_that_is_unavailable_is_passed_on_as_the_same_instance_and_is_a_skipped_vault()
    {
        using var harness = new AzureTestHarness();
        var thrown = new CredentialUnavailableException("The credential is not available.");
        var scanner = harness.CreateScanner(configureOptions: options => options.Credential = new ThrowingCredential(thrown));

        var scan = await scanner.GetVulnerableCertificatesAsync(CertificateFixtures.MainVaultUri, cancellationToken: TestContext.Current.CancellationToken);
        var fromListing = await Assert.ThrowsAsync<CredentialUnavailableException>(async () =>
            await scanner.GetKeyVaultsAsync(CertificateFixtures.SubscriptionId, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken));

        var skipped = Assert.Single(scan.Skipped);
        Assert.Equal((SkipReason.AuthenticationFailed, "CredentialUnavailableException"), (skipped.Reason, skipped.ErrorCode));
        Assert.Same(thrown, fromListing);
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

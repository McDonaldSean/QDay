// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Net.Sockets;

using Azure;
using Azure.Core;
using Azure.Identity;

using QDay.Azure.Internal;
using QDay.Core.Model;

namespace QDay.Azure.Tests;

/// <summary>
/// Section 20.2 and 20.7.2: a caller that cancelled while the Resource Graph request was in flight gets an <see cref="OperationCanceledException"/> (its token is the
/// caller's and it has no inner exception, because the message of the original can quote the body), whatever known failure of the service, the network or the
/// credential came back. Without the cancellation the SDK's exception goes to the caller as before. A bug and a refusal of the guard are thrown as they are, also when the
/// caller cancelled.
/// </summary>
public class VaultListingCancellationTests
{
    private const string Marker = "SECRET-BODY-MARKER";

    private static bool IsGraph(RecordedRequest request) => request.Method == "POST" && request.Url.AbsolutePath == "/providers/Microsoft.ResourceGraph/resources";

    private static bool IsTenantList(RecordedRequest request) => request.Method == "GET" && request.Url.AbsolutePath == "/tenants";

    // What the Resource Graph request comes back with: it throws, or it answers.
    public static TheoryData<string> Failures() => new()
    {
        "IOException",
        "SocketException",
        "TimeoutException",
        "HttpRequestException",
        "401",
        "403",
        "429",
        "500",
    };

    private static HttpResponseMessage Fail(string failure) => failure switch
    {
        "IOException" => throw new IOException("The connection was torn down. " + Marker),
        "SocketException" => throw new SocketException((int)SocketError.ConnectionReset),
        "TimeoutException" => throw new TimeoutException("The request timed out. " + Marker),
        "HttpRequestException" => throw new HttpRequestException(HttpRequestError.ConnectionError, "No connection. " + Marker),
        "401" => CertificateFixtures.ServiceError(HttpStatusCode.Unauthorized, "InvalidAuthenticationToken"),
        "403" => CertificateFixtures.ServiceError(HttpStatusCode.Forbidden, "Forbidden"),
        "429" => CertificateFixtures.ServiceError(HttpStatusCode.TooManyRequests, "TooManyRequests"),
        _ => CertificateFixtures.ServiceError(HttpStatusCode.InternalServerError, "InternalError"),
    };

    // The token goes to GetKeyVaultsAsync only. A token that is also given to the enumeration would be linked with it, and the exception would carry the linked one.
    private static async Task ListAsync(AzureKeyVaultScanner scanner, CancellationToken cancellationToken)
    {
        await foreach (var unused in scanner.GetKeyVaultsAsync(CertificateFixtures.SubscriptionId, cancellationToken))
        {
            // The listing is expected to fail.
        }
    }

    [Theory]
    [MemberData(nameof(Failures))]
    public async Task A_caller_that_cancelled_while_the_request_was_in_flight_gets_a_cancellation_whatever_known_failure_came_back(string failure)
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        harness.Handler.Override(
            IsGraph,
            _ =>
            {
                source.Cancel();
                return Fail(failure);
            });
        var scanner = harness.CreateScanner();

        var exception = await Assert.ThrowsAsync<OperationCanceledException>(() => ListAsync(scanner, source.Token));

        Assert.Equal(source.Token, exception.CancellationToken);
        Assert.Null(exception.InnerException);
        Assert.DoesNotContain(Marker, exception.ToString(), StringComparison.Ordinal);
        Assert.Single(harness.Handler.Requests, IsGraph);
    }

    [Fact]
    public async Task A_caller_that_cancelled_while_the_credential_failed_with_an_authentication_failure_gets_a_cancellation()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        var credential = new CancellingCredential(source);
        var scanner = harness.CreateScanner(configureOptions: options => options.Credential = credential);

        var exception = await Assert.ThrowsAsync<OperationCanceledException>(() => ListAsync(scanner, source.Token));

        Assert.Equal(source.Token, exception.CancellationToken);
        Assert.Null(exception.InnerException);

        // The credential was asked for the token of the tenant list, and then for the token of the Resource Graph request, which is the one that cancelled.
        Assert.Equal(2, credential.Calls);
        Assert.Contains(harness.Handler.Requests, IsTenantList);
        Assert.DoesNotContain(harness.Handler.Requests, IsGraph);
    }

    // Without the cancellation the same overrides give what they gave before: the SDK's exception, never a cancellation.

    [Fact]
    public async Task Without_a_cancellation_an_IOException_of_the_request_is_the_sdks_exception_and_not_a_cancellation()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsGraph, _ => Fail("IOException"));
        var scanner = harness.CreateScanner();

        var exception = await Record.ExceptionAsync(() => ListAsync(scanner, TestContext.Current.CancellationToken));

        Assert.NotNull(exception);
        Assert.IsNotAssignableFrom<OperationCanceledException>(exception);
        Assert.IsNotType<InvalidDataException>(exception);
        Assert.True(AzureErrors.TryMap(exception, out var reason, out var code), exception.GetType().Name);
        Assert.Equal((SkipReason.Unreachable, "NoResponse"), (reason, code));
    }

    [Fact]
    public async Task Without_a_cancellation_a_500_of_the_request_is_the_sdks_exception_and_not_a_cancellation()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsGraph, _ => Fail("500"));
        var scanner = harness.CreateScanner();

        var exception = await Assert.ThrowsAsync<RequestFailedException>(() => ListAsync(scanner, TestContext.Current.CancellationToken));

        Assert.Equal(500, exception.Status);
    }

    // A bug surfaces as it is, also for a caller that cancelled.

    [Fact]
    public async Task A_bug_that_the_request_throws_is_thrown_as_it_is_also_when_the_caller_cancelled()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        harness.Handler.Override(
            IsGraph,
            _ =>
            {
                source.Cancel();
                throw new NotSupportedException("A bug.");
            });
        var scanner = harness.CreateScanner();

        var exception = await Assert.ThrowsAsync<NotSupportedException>(() => ListAsync(scanner, source.Token));

        Assert.Equal("A bug.", exception.Message);
    }

    [Fact]
    public async Task A_refusal_of_the_guard_that_the_request_throws_is_thrown_as_it_is_also_when_the_caller_cancelled()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        var refusal = new ReadOnlyGuardException("refused");
        harness.Handler.Override(
            IsGraph,
            _ =>
            {
                source.Cancel();
                throw refusal;
            });
        var scanner = harness.CreateScanner();

        var exception = await Assert.ThrowsAsync<ReadOnlyGuardException>(() => ListAsync(scanner, source.Token));

        Assert.Same(refusal, exception);
    }

    // Section 21.1: the answer is not looked at once the caller cancelled. The body is one that the SDK reads without complaint and that ReadRows then refuses (the data is not an array).

    private const string DataThatIsNotAnArray = "{\"totalRecords\":1,\"count\":1,\"data\":5,\"facets\":[],\"resultTruncated\":\"false\"}";

    [Fact]
    public async Task A_caller_that_cancelled_while_an_answer_with_data_that_is_not_an_array_came_back_gets_a_cancellation_and_not_a_claim_about_the_answer()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        harness.Handler.Override(
            IsGraph,
            _ =>
            {
                source.Cancel();
                return FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, DataThatIsNotAnArray);
            });
        var scanner = harness.CreateScanner();

        var exception = await Assert.ThrowsAsync<OperationCanceledException>(() => ListAsync(scanner, source.Token));

        Assert.Equal(source.Token, exception.CancellationToken);
        Assert.Null(exception.InnerException);
        Assert.Single(harness.Handler.Requests, IsGraph);
    }

    // The control of the test above. No existing test pins this text for this answer (Data_that_is_not_an_array_is_invalid asserts the type for another body).
    [Fact]
    public async Task Without_a_cancellation_an_answer_with_data_that_is_not_an_array_is_the_fixed_invalid_data_exception()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsGraph, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, DataThatIsNotAnArray));
        var scanner = harness.CreateScanner();

        var exception = await Assert.ThrowsAsync<InvalidDataException>(() => ListAsync(scanner, TestContext.Current.CancellationToken));

        Assert.Equal("Resource Graph answered with data that is not an array of rows.", exception.Message);
    }

    // The last page, answered completely after the caller cancelled, is not read either.
    [Fact]
    public async Task A_caller_that_cancelled_while_the_last_page_came_back_complete_gets_a_cancellation_and_no_other_page_is_asked_for()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        var normalAnswer = FixtureJson.Root("graph-vaults-all").GetProperty("response").GetProperty("body").GetRawText();
        harness.Handler.Override(
            IsGraph,
            _ =>
            {
                source.Cancel();
                return FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, normalAnswer);
            });
        var scanner = harness.CreateScanner();

        var exception = await Assert.ThrowsAsync<OperationCanceledException>(() => ListAsync(scanner, source.Token));

        Assert.Equal(source.Token, exception.CancellationToken);
        Assert.Single(harness.Handler.Requests, IsGraph);
    }

    // Section 21.3, item 2, an accepted consequence of the wide net (17.1): TryMap takes an InvalidOperationException for an answer that could not be read, whatever caused it,
    // so a caller that cancelled gets the cancellation for it too. This is a decision, not an oversight.
    [Fact]
    public async Task A_caller_that_cancelled_gets_a_cancellation_also_for_an_invalid_operation_that_the_wide_net_takes_for_an_unreadable_answer()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        harness.Handler.Override(
            IsGraph,
            _ =>
            {
                source.Cancel();
                throw new InvalidOperationException("A bug. " + Marker);
            });
        var scanner = harness.CreateScanner();

        var exception = await Assert.ThrowsAsync<OperationCanceledException>(() => ListAsync(scanner, source.Token));

        Assert.Equal(source.Token, exception.CancellationToken);
        Assert.Null(exception.InnerException);
        Assert.DoesNotContain(Marker, exception.ToString(), StringComparison.Ordinal);
    }

    // Section 21.2: the tenant lookup is shared and goes on without a caller that cancelled, so a refusal of the guard that happens in it afterwards is thrown by the next call.
    // Page 1 of the tenant list links to another host: the guard refuses the request for page 2. The link is the same in both tests, so that the control is the twin.

    private const string TenantPageWithForeignLink = "{\"value\":[],\"nextLink\":\"https://evil.example/tenants?api-version=2022-12-01\"}";

    [Fact]
    public async Task A_caller_that_cancelled_while_the_tenant_lookup_was_refused_by_the_guard_gets_the_cancellation_and_the_next_call_gets_the_refusal()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        using var firstListingEnded = new ManualResetEventSlim();
        harness.Handler.Override(
            IsTenantList,
            _ =>
            {
                source.Cancel();

                // The lookup must not end before the first listing has seen its cancellation: a lookup that has already failed when a caller starts to wait
                // gives its failure to that caller. The thirty seconds are only a net that turns a hang into a failure.
                Assert.True(firstListingEnded.Wait(TimeSpan.FromSeconds(30)), "The first listing did not end.");
                return FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, TenantPageWithForeignLink);
            });
        var scanner = harness.CreateScanner();

        var cancelled = await Assert.ThrowsAsync<OperationCanceledException>(() => ListAsync(scanner, source.Token));

        Assert.Equal(source.Token, cancelled.CancellationToken);
        Assert.Null(cancelled.InnerException);
        firstListingEnded.Set();

        // A failed lookup is not kept: the next call, with a token that is not cancelled, gets the refusal. How many tenant lists were requested is not asserted: the
        // first lookup may or may not have ended when the second call started.
        await Assert.ThrowsAsync<ReadOnlyGuardException>(() => ListAsync(scanner, TestContext.Current.CancellationToken));

        // All requests, not only the authenticated ones: the point is that nothing was sent.
        Assert.DoesNotContain(harness.Handler.Requests, request => request.Url.IdnHost == "evil.example");
        Assert.DoesNotContain(harness.Handler.Requests, IsGraph);
        harness.AssertNoUnmatched();
    }

    // Any failure of the shared lookup that happens after the caller cancelled goes to the next call, a bug too.
    [Fact]
    public async Task A_caller_that_cancelled_while_the_tenant_lookup_failed_with_a_bug_gets_the_cancellation_and_the_next_call_gets_the_bug()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        using var firstListingEnded = new ManualResetEventSlim();
        harness.Handler.Override(
            IsTenantList,
            _ =>
            {
                source.Cancel();

                // The lookup must not end before the first listing has seen its cancellation: a lookup that has already failed when a caller starts to wait
                // gives its failure to that caller. The thirty seconds are only a net that turns a hang into a failure.
                Assert.True(firstListingEnded.Wait(TimeSpan.FromSeconds(30)), "The first listing did not end.");
                throw new NotSupportedException("A bug. " + Marker);
            });
        var scanner = harness.CreateScanner();

        var cancelled = await Assert.ThrowsAsync<OperationCanceledException>(() => ListAsync(scanner, source.Token));

        Assert.Equal(source.Token, cancelled.CancellationToken);
        Assert.Null(cancelled.InnerException);
        Assert.DoesNotContain(Marker, cancelled.ToString(), StringComparison.Ordinal);
        firstListingEnded.Set();

        // A failed lookup is not kept: the next call, with a token that is not cancelled, gets the bug.
        await Assert.ThrowsAsync<NotSupportedException>(() => ListAsync(scanner, TestContext.Current.CancellationToken));

        Assert.DoesNotContain(harness.Handler.Requests, IsGraph);
    }

    [Fact]
    public async Task Without_a_cancellation_a_tenant_list_page_that_links_to_another_host_makes_the_first_listing_throw_the_refusal_of_the_guard()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsTenantList, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, TenantPageWithForeignLink));
        var scanner = harness.CreateScanner();

        await Assert.ThrowsAsync<ReadOnlyGuardException>(() => ListAsync(scanner, TestContext.Current.CancellationToken));

        Assert.DoesNotContain(harness.Handler.Requests, request => request.Url.IdnHost == "evil.example");
        Assert.DoesNotContain(harness.Handler.Requests, IsGraph);
        harness.AssertNoUnmatched();
    }

    // A refusal of the guard wins over the cancellation. The vault has a host of its own: the Key Vault client remembers a challenge for the whole process.
    // The challenge passes the client's own check (the resource is a parent domain of the vault host) and asks for another scope, which the credential wrapper refuses.

    [Fact]
    public async Task A_refusal_of_the_guard_wins_over_the_cancellation_of_the_caller()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        const string Host = "kv-qday-cancel-evil.vault.azure.net";
        harness.Handler.Override(
            request => request.Url.IdnHost == Host && !request.Authenticated,
            _ =>
            {
                source.Cancel();
                return Challenge("resource=\"https://azure.net\"");
            });
        var scanner = harness.CreateScanner();

        await Assert.ThrowsAsync<ReadOnlyGuardException>(() => scanner.GetVulnerableCertificatesAsync(new Uri("https://" + Host + "/"), cancellationToken: source.Token));

        Assert.Empty(harness.Credential.Requests);
    }

    private static HttpResponseMessage Challenge(string parameters)
    {
        var response = FixtureReplayHandler.JsonResponse(HttpStatusCode.Unauthorized, "{\"error\":{\"code\":\"Unauthorized\",\"message\":\"AKV10000: Request is missing a Bearer or PoP token.\"}}");
        response.Headers.TryAddWithoutValidation(
            "WWW-Authenticate",
            "Bearer authorization=\"https://login.microsoftonline.com/22222222-2222-2222-2222-222222222222\", " + parameters);
        return response;
    }

    /// <summary>
    /// A credential whose first token is already expired, so that the SDK asks again for the next request, and whose second answer cancels the caller and throws
    /// an <see cref="AuthenticationFailedException"/> that wraps the cancellation. The two token requests are the one of the tenant list and the one of the Resource Graph request.
    /// </summary>
    private sealed class CancellingCredential : TokenCredential
    {
        private readonly CancellationTokenSource _source;
        private int _calls;

        public CancellingCredential(CancellationTokenSource source)
        {
            _source = source;
        }

        public int Calls => Volatile.Read(ref _calls);

        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) => Issue();

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) => new(Issue());

        private AccessToken Issue()
        {
            if (Interlocked.Increment(ref _calls) == 1)
            {
                return new AccessToken("fake-token-for-tests", TimeProvider.System.GetUtcNow().AddMinutes(-1));
            }

            _source.Cancel();
            throw new AuthenticationFailedException("The credential wrapped the cancellation.", new OperationCanceledException(_source.Token));
        }
    }
}

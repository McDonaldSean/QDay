// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net;

using Azure.Core;
using Azure.Identity;

using Microsoft.Extensions.Logging.Abstractions;

using QDay.Azure.Internal;
using QDay.Core.Model;

namespace QDay.Azure.Tests;

/// <summary>
/// Section 18.2: a caller that cancelled gets an <see cref="OperationCanceledException"/>, whatever came back from the request that was in flight (an
/// <see cref="IOException"/> from the torn-down connection, an <see cref="AuthenticationFailedException"/> from a credential that wraps the cancellation).
/// A timeout that is not the caller's cancellation is still a skipped entry.
/// </summary>
public class CancellationOfTheCallerTests
{
    private const string Leaf = "rsa2048-leaf";
    private const string Long = "rsa2048-long";

    private static bool IsMainList(RecordedRequest request) => CertificateFixtures.IsListOf(request, CertificateFixtures.MainHost);

    private static bool IsGraph(RecordedRequest request) => request.Method == "POST" && request.Url.AbsolutePath == "/providers/Microsoft.ResourceGraph/resources";

    private static string ListOf(params string[] names) =>
        "{\"value\":[" + string.Join(",", names.Select(name => "{\"id\":\"https://kv-qday-main.vault.azure.net/certificates/" + name + "\",\"attributes\":{\"enabled\":true}}")) + "]}";

    // What the torn-down request throws once the caller has cancelled. The three are not an OperationCanceledException.
    // The InvalidOperationException row is a decision (section 21.3, item 2): TryMap takes an InvalidOperationException for an answer that could not be read, whatever caused it,
    // so the caller that cancelled gets the cancellation for it too. The same decision for the Resource Graph request is pinned in VaultListingCancellationTests.
    public static TheoryData<string> Failures() => new()
    {
        "IOException",
        "InvalidOperationException",
        "AuthenticationFailedException",
    };

    private const string Marker = "qday-test-marker-7f3a";

    private static Exception FailureOf(string name, CancellationTokenSource source) => name switch
    {
        "IOException" => new IOException("The connection was torn down. " + Marker),
        "InvalidOperationException" => new InvalidOperationException("The state does not allow this. " + Marker),
        _ => new AuthenticationFailedException("The credential wrapped the cancellation. " + Marker, new OperationCanceledException(source.Token)),
    };

    // 1. The handler cancels the caller's token while a request is in flight and then throws something that is not a cancellation.

    [Theory]
    [MemberData(nameof(Failures))]
    public async Task A_caller_that_cancelled_while_the_last_certificate_was_read_gets_a_cancellation_whatever_the_request_throws(string failure)
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        harness.Handler.Override(IsMainList, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, ListOf(Leaf, Long)));
        harness.Handler.Override(
            request => CertificateFixtures.IsGetOf(request, Long),
            _ =>
            {
                source.Cancel();
                throw FailureOf(failure, source);
            });
        var scanner = harness.CreateScanner();

        var exception = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => scanner.GetVulnerableCertificatesAsync(CertificateFixtures.MainVaultUri, cancellationToken: source.Token));

        Assert.Equal(source.Token, exception.CancellationToken);
        Assert.Null(exception.InnerException);
        Assert.DoesNotContain(Marker, exception.ToString(), StringComparison.Ordinal);

        // The last certificate was the one that was in flight.
        Assert.Contains(harness.Handler.Requests, request => CertificateFixtures.IsGetOf(request, Long));
    }

    [Theory]
    [MemberData(nameof(Failures))]
    public async Task A_caller_that_cancelled_while_the_list_was_read_gets_a_cancellation_whatever_the_request_throws(string failure)
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        harness.Handler.Override(
            IsMainList,
            _ =>
            {
                source.Cancel();
                throw FailureOf(failure, source);
            });
        var scanner = harness.CreateScanner();

        var exception = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => scanner.GetVulnerableCertificatesAsync(CertificateFixtures.MainVaultUri, cancellationToken: source.Token));

        Assert.Equal(source.Token, exception.CancellationToken);
        Assert.Null(exception.InnerException);
        Assert.DoesNotContain(Marker, exception.ToString(), StringComparison.Ordinal);
    }

    // 2. The credential cancels and throws an AuthenticationFailedException that wraps the cancellation.

    [Fact]
    public async Task A_credential_that_cancels_and_throws_an_authentication_failure_while_the_list_is_read_gives_a_cancellation()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        var credential = new ScriptedCredential(_ =>
        {
            source.Cancel();
            throw new AuthenticationFailedException("The credential wrapped the cancellation.", new OperationCanceledException(source.Token));
        });
        var scanner = harness.CreateScanner(configureOptions: options => options.Credential = credential);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => scanner.GetVulnerableCertificatesAsync(CertificateFixtures.MainVaultUri, cancellationToken: source.Token));

        Assert.True(credential.Calls >= 1);
    }

    [Fact]
    public async Task A_credential_that_cancels_and_throws_an_authentication_failure_while_the_last_certificate_is_read_gives_a_cancellation()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        harness.Handler.Override(IsMainList, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, ListOf(Leaf, Long)));

        // The tokens are already expired when they are issued, so the SDK asks the credential for every request. The credential fails the way the test says
        // once the request for the first certificate has been seen: the next request is the one for the last certificate.
        var credential = new ScriptedCredential(_ =>
        {
            if (harness.Handler.Requests.Any(request => CertificateFixtures.IsGetOf(request, Leaf)))
            {
                source.Cancel();
                throw new AuthenticationFailedException("The credential wrapped the cancellation.", new OperationCanceledException(source.Token));
            }

            return new AccessToken("fake-token-for-tests", TimeProvider.System.GetUtcNow().AddMinutes(-1));
        });
        var scanner = harness.CreateScanner(configureOptions: options => options.Credential = credential);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => scanner.GetVulnerableCertificatesAsync(CertificateFixtures.MainVaultUri, cancellationToken: source.Token));

        Assert.Contains(harness.Handler.Requests, request => CertificateFixtures.IsGetOf(request, Leaf));
        Assert.DoesNotContain(harness.Handler.Requests, request => CertificateFixtures.IsGetOf(request, Long));
    }

    // 3. Resource Graph.

    [Fact]
    public async Task A_caller_that_cancelled_while_a_resource_graph_answer_that_cannot_be_read_came_back_gets_a_cancellation_and_not_an_invalid_data_exception()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        harness.Handler.Override(
            IsGraph,
            _ =>
            {
                source.Cancel();
                return FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "<html>The proxy says hello</html>");
            });
        var scanner = harness.CreateScanner();

        var exception = await Record.ExceptionAsync(async () =>
            await scanner.GetKeyVaultsAsync(CertificateFixtures.SubscriptionId, source.Token).ToListAsync(TestContext.Current.CancellationToken));

        Assert.IsAssignableFrom<OperationCanceledException>(exception);
        Assert.Single(harness.Handler.Requests, IsGraph);
    }

    // 4. The check in the loop that no test protected.

    [Fact]
    public async Task A_token_that_is_cancelled_once_the_first_certificate_is_answered_stops_the_read_and_the_other_names_are_not_turned_into_skipped_entries()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        harness.Handler.Override(IsMainList, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, ListOf(Leaf, "a.b", "issuers")));
        harness.Handler.Override(
            request => CertificateFixtures.IsGetOf(request, Leaf),
            _ =>
            {
                source.Cancel();
                return FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, CertificateFixtures.GetBody(Leaf).GetRawText());
            });
        var reader = new KeyVaultCertificateReader(harness.CreateClients());

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => reader.ReadAsync(CertificateFixtures.MainVault(), NullLogger.Instance, source.Token));

        // Without the cancellation the same list gives two skipped entries for the other names; the control below pins that, so the test above is about the loop.
        Assert.Contains(harness.Handler.Requests, request => CertificateFixtures.IsGetOf(request, Leaf));
    }

    [Fact]
    public async Task Without_a_cancellation_the_same_list_gives_the_certificate_and_two_skipped_entries()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsMainList, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, ListOf(Leaf, "a.b", "issuers")));
        var reader = new KeyVaultCertificateReader(harness.CreateClients());

        var result = await reader.ReadAsync(CertificateFixtures.MainVault(), NullLogger.Instance, TestContext.Current.CancellationToken);

        Assert.Equal([Leaf], result.Assets.Select(asset => asset.Name));
        Assert.Equal([(SkipReason.Unsupported, "InvalidCertificateName"), (SkipReason.Unsupported, "ReservedCertificateName")], result.Skipped.Select(skipped => (skipped.Reason, skipped.ErrorCode)));
    }

    // 5. A timeout that is not the caller's cancellation is still a skipped entry.

    public static TheoryData<string> Timeouts() => new()
    {
        "TaskCanceledException",
        "OperationCanceledException",
    };

    private static Exception TimeoutOf(string name) => name == "TaskCanceledException"
        ? new TaskCanceledException("The request timed out.")
        : new OperationCanceledException("The request timed out.");

    [Theory]
    [MemberData(nameof(Timeouts))]
    public async Task A_timeout_while_the_list_is_read_is_a_skipped_vault_when_the_caller_did_not_cancel(string timeout)
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsMainList, _ => throw TimeoutOf(timeout));
        var scanner = harness.CreateScanner();

        var scan = await scanner.GetVulnerableCertificatesAsync(CertificateFixtures.MainVaultUri, cancellationToken: TestContext.Current.CancellationToken);

        Assert.False(scan.IsComplete);
        var skipped = Assert.Single(scan.Skipped);
        Assert.Equal((SkipReason.Unreachable, "Timeout", "Microsoft.KeyVault/vaults"), (skipped.Reason, skipped.ErrorCode, skipped.ResourceType));
    }

    [Theory]
    [MemberData(nameof(Timeouts))]
    public async Task A_timeout_while_a_certificate_is_read_stops_the_vault_as_a_skipped_vault_when_the_caller_did_not_cancel(string timeout)
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsMainList, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, ListOf(Leaf, Long)));
        harness.Handler.Override(request => CertificateFixtures.IsGetOf(request, Long), _ => throw TimeoutOf(timeout));
        var scanner = harness.CreateScanner();

        var scan = await scanner.GetVulnerableCertificatesAsync(CertificateFixtures.MainVaultUri, cancellationToken: TestContext.Current.CancellationToken);

        Assert.False(scan.IsComplete);
        Assert.Equal(1, scan.CertificatesExamined);
        var skipped = Assert.Single(scan.Skipped);
        Assert.Equal((SkipReason.Unreachable, "Timeout", "Microsoft.KeyVault/vaults"), (skipped.Reason, skipped.ErrorCode, skipped.ResourceType));
    }

    [Theory]
    [MemberData(nameof(Timeouts))]
    public async Task A_timeout_of_the_resource_graph_request_is_not_replaced_and_maps_to_a_timeout_when_the_caller_did_not_cancel(string timeout)
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsGraph, _ => throw TimeoutOf(timeout));
        var scanner = harness.CreateScanner();

        var exception = await Record.ExceptionAsync(async () =>
            await scanner.GetKeyVaultsAsync(CertificateFixtures.SubscriptionId, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken));

        Assert.NotNull(exception);
        Assert.IsNotType<InvalidDataException>(exception);
        Assert.True(AzureErrors.TryMap(exception, out var reason, out var code), exception.GetType().Name);
        Assert.Equal((SkipReason.Unreachable, "Timeout"), (reason, code));
    }

    /// <summary>A credential that does what the test says each time it is asked, and counts the calls.</summary>
    private sealed class ScriptedCredential : TokenCredential
    {
        private readonly Func<TokenRequestContext, AccessToken> _issue;
        private int _calls;

        public ScriptedCredential(Func<TokenRequestContext, AccessToken> issue)
        {
            _issue = issue;
        }

        public int Calls => Volatile.Read(ref _calls);

        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _calls);
            return _issue(requestContext);
        }

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _calls);
            return new ValueTask<AccessToken>(_issue(requestContext));
        }
    }
}

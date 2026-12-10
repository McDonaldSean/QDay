// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net;

using Azure.Core;

using QDay.Core.Model;

namespace QDay.Azure.Tests;

/// <summary>
/// Section 20.1 and 20.7.1: the SDK's own retries switched on. The first attempt of a request fails with something the SDK retries, the caller cancels, and the
/// second attempt throws a cancellation; the SDK then throws an <see cref="AggregateException"/> (its last attempt is the cancellation). The caller must get an
/// <see cref="OperationCanceledException"/>, whatever the stage. These are the only tests that switch the retries on, and the only place where a delay appears:
/// the retry delay is 1 ms and it orders nothing. Every other test of the project switches the retries off, which is what once hid this.
/// </summary>
/// <remarks>
/// What the SDK (Azure.Core 1.65.0) actually threw in these cases, read from a run: for the retried failure and a cancellation on the second attempt it threw
/// <c>AggregateException("Retry failed after 2 tries...")</c> with two inner exceptions: the first attempt (<c>IOException</c>; or <c>RequestFailedException</c>
/// with an inner <c>HttpRequestException</c> for an <c>HttpRequestException</c>; or <c>TaskCanceledException</c>) and then a <c>TaskCanceledException</c> with the message
/// "The operation was canceled." (for the second attempt thrown as a <c>TaskCanceledException</c> and as a plain <c>OperationCanceledException</c> alike). It stopped retrying after the cancellation: two
/// requests, not four. With no cancellation and timeouts until the retries run out it threw an <c>AggregateException</c> of four attempts, the first
/// one and three <c>TaskCanceledException</c>.
/// </remarks>
public class RetryThenCancelTests
{
    private const string Leaf = "rsa2048-leaf";

    private static bool IsMainList(RecordedRequest request) => CertificateFixtures.IsListOf(request, CertificateFixtures.MainHost);

    private static bool IsGraph(RecordedRequest request) => request.Method == "POST" && request.Url.AbsolutePath == "/providers/Microsoft.ResourceGraph/resources";

    private static bool IsStage(string stage, RecordedRequest request) => stage switch
    {
        "list" => IsMainList(request),
        "certificate" => CertificateFixtures.IsGetOf(request, Leaf),
        _ => IsGraph(request),
    };

    public static TheoryData<string, string, string> Rows()
    {
        var data = new TheoryData<string, string, string>();
        foreach (var stage in new[] { "list", "certificate", "graph" })
        {
            foreach (var first in new[] { "IOException", "HttpRequestException", "TaskCanceledException" })
            {
                foreach (var second in new[] { "TaskCanceledException", "OperationCanceledException" })
                {
                    data.Add(stage, first, second);
                }
            }
        }

        return data;
    }

    public static TheoryData<string, string> ControlRows()
    {
        var data = new TheoryData<string, string>();
        foreach (var stage in new[] { "list", "certificate" })
        {
            foreach (var first in new[] { "IOException", "HttpRequestException", "TaskCanceledException" })
            {
                data.Add(stage, first);
            }
        }

        return data;
    }

    // The same retries for both clients. The 1 ms delay orders nothing: no test waits for it to pass.
    private static void WithRetries(AzureClientKind kind, ClientOptions options)
    {
        options.Retry.MaxRetries = 3;
        options.Retry.Mode = RetryMode.Fixed;
        options.Retry.Delay = TimeSpan.FromMilliseconds(1);
    }

    private static Exception First(string name) => name switch
    {
        "IOException" => new IOException("The connection was torn down."),
        "HttpRequestException" => new HttpRequestException(HttpRequestError.ConnectionError, "No connection."),
        _ => new TaskCanceledException("The request timed out."),
    };

    private static string ListOf(string name) =>
        "{\"value\":[{\"id\":\"https://kv-qday-main.vault.azure.net/certificates/" + name + "\",\"attributes\":{\"enabled\":true}}]}";

    // The stage is the request that is answered by the script; the list is read normally when the stage is the certificate.
    private static void Script(AzureTestHarness harness, string stage, Func<int, HttpResponseMessage> answer)
    {
        if (stage == "certificate")
        {
            harness.Handler.Override(IsMainList, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, ListOf(Leaf)));
        }

        var calls = 0;
        harness.Handler.Override(request => IsStage(stage, request), _ => answer(Interlocked.Increment(ref calls)));
    }

    private static Task<object> RunAsync(AzureKeyVaultScanner scanner, string stage, CancellationToken cancellationToken) => stage == "graph"
        ? ListVaultsAsync(scanner, cancellationToken)
        : ReadVaultAsync(scanner, cancellationToken);

    // The token goes to GetKeyVaultsAsync only. A token that is also given to the enumeration would be linked with it, and the exception would carry the linked one.
    private static async Task<object> ListVaultsAsync(AzureKeyVaultScanner scanner, CancellationToken cancellationToken)
    {
        var vaults = new List<AzureKeyVault>();
        await foreach (var vault in scanner.GetKeyVaultsAsync(CertificateFixtures.SubscriptionId, cancellationToken))
        {
            vaults.Add(vault);
        }

        return vaults;
    }

    private static async Task<object> ReadVaultAsync(AzureKeyVaultScanner scanner, CancellationToken cancellationToken) =>
        await scanner.GetVulnerableCertificatesAsync(CertificateFixtures.MainVaultUri, cancellationToken: cancellationToken);

    [Theory]
    [MemberData(nameof(Rows))]
    public async Task A_caller_that_cancelled_on_the_second_attempt_gets_a_cancellation_and_not_the_aggregate_of_the_retries(string stage, string first, string second)
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        Script(harness, stage, call =>
        {
            if (call == 1)
            {
                throw First(first);
            }

            source.Cancel();
            throw second == "TaskCanceledException" ? new TaskCanceledException("x", null, source.Token) : new OperationCanceledException(source.Token);
        });
        var scanner = harness.CreateScanner(configure: WithRetries);

        var exception = await Assert.ThrowsAsync<OperationCanceledException>(() => RunAsync(scanner, stage, source.Token));

        Assert.Equal(source.Token, exception.CancellationToken);

        // The stage saw the failed attempt and the one that cancelled, and no third one.
        Assert.Equal(2, harness.Handler.Requests.Count(request => request.Authenticated && IsStage(stage, request)));
        harness.AssertNoUnmatched();
    }

    // The control: the same retries and no cancellation. A first failure and then timeouts until the retries run out is a skipped vault, and the SDK's aggregate of
    // the four attempts is the proof that the retries were on.
    [Theory]
    [MemberData(nameof(ControlRows))]
    public async Task Without_a_cancellation_a_first_failure_and_then_timeouts_until_the_retries_run_out_give_a_skipped_vault_that_is_unreachable_with_a_timeout(string stage, string first)
    {
        using var harness = new AzureTestHarness();
        Script(harness, stage, call => throw (call == 1 ? First(first) : new TaskCanceledException("The request timed out.")));
        var scanner = harness.CreateScanner(configure: WithRetries);

        var scan = await scanner.GetVulnerableCertificatesAsync(CertificateFixtures.MainVaultUri, cancellationToken: TestContext.Current.CancellationToken);

        Assert.False(scan.IsComplete);
        var skipped = Assert.Single(scan.Skipped);
        Assert.Equal((SkipReason.Unreachable, "Timeout", "Microsoft.KeyVault/vaults"), (skipped.Reason, skipped.ErrorCode, skipped.ResourceType));

        // One attempt and three retries.
        Assert.Equal(4, harness.Handler.Requests.Count(request => request.Authenticated && IsStage(stage, request)));
    }

    [Fact]
    public async Task Without_a_cancellation_the_vault_listing_throws_the_aggregate_of_the_retries_and_never_a_cancellation()
    {
        using var harness = new AzureTestHarness();
        Script(harness, "graph", call => throw (call == 1 ? new IOException("The connection was torn down.") : new TaskCanceledException("The request timed out.")));
        var scanner = harness.CreateScanner(configure: WithRetries);

        var exception = await Record.ExceptionAsync(() => ListVaultsAsync(scanner, TestContext.Current.CancellationToken));

        var aggregate = Assert.IsType<AggregateException>(exception);
        Assert.IsType<TaskCanceledException>(aggregate.InnerExceptions[^1]);
        Assert.Equal(4, harness.Handler.Requests.Count(request => request.Authenticated && IsGraph(request)));
    }
}

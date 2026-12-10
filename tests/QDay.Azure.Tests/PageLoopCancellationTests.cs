// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net;

using Microsoft.Extensions.Logging.Abstractions;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>
/// Section 20.3 and 20.7.4: the page loops look at the caller's token. The transport of the tests does not look at the token: the caller cancels while page 1 is
/// answered, and page 2 must not be asked for.
/// </summary>
public class PageLoopCancellationTests
{
    private const string Leaf = "rsa2048-leaf";

    private static bool IsMainList(RecordedRequest request) => CertificateFixtures.IsListOf(request, CertificateFixtures.MainHost);

    private static bool IsGraph(RecordedRequest request) => request.Method == "POST" && request.Url.AbsolutePath == "/providers/Microsoft.ResourceGraph/resources";

    private static bool IsPage2(RecordedRequest request) => IsMainList(request) && request.Url.Query.Contains("skiptoken", StringComparison.Ordinal);

    [Fact]
    public async Task The_reader_does_not_ask_for_the_second_page_of_the_list_once_the_caller_cancelled_while_the_first_was_answered()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        harness.Handler.Override(
            IsMainList,
            request =>
            {
                if (IsPage2(request))
                {
                    // Page 2 would be answered normally.
                    return FixtureReplayHandler.JsonResponse(
                        HttpStatusCode.OK,
                        "{\"value\":[{\"id\":\"https://kv-qday-main.vault.azure.net/certificates/" + Leaf + "\",\"attributes\":{\"enabled\":true}}]}");
                }

                // Page 1 has no names and a link to page 2, and the caller cancels while it is answered.
                source.Cancel();
                return FixtureReplayHandler.JsonResponse(
                    HttpStatusCode.OK,
                    "{\"value\":[],\"nextLink\":\"https://kv-qday-main.vault.azure.net/certificates?api-version=2026-04-01&$skiptoken=page2\"}");
            });
        var reader = new KeyVaultCertificateReader(harness.CreateClients());

        await Assert.ThrowsAsync<OperationCanceledException>(() => reader.ReadAsync(CertificateFixtures.MainVault(), NullLogger.Instance, source.Token));

        // All requests, not only the authenticated ones: the point is that page 2 was never sent.
        Assert.Contains(harness.Handler.Requests, IsMainList);
        Assert.DoesNotContain(harness.Handler.Requests, IsPage2);
        Assert.DoesNotContain(harness.Handler.Requests, request => CertificateFixtures.IsGetOf(request, Leaf));
    }

    [Fact]
    public async Task Without_a_cancellation_the_same_list_is_read_to_its_second_page()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(
            IsMainList,
            request => IsPage2(request)
                ? FixtureReplayHandler.JsonResponse(
                    HttpStatusCode.OK,
                    "{\"value\":[{\"id\":\"https://kv-qday-main.vault.azure.net/certificates/" + Leaf + "\",\"attributes\":{\"enabled\":true}}]}")
                : FixtureReplayHandler.JsonResponse(
                    HttpStatusCode.OK,
                    "{\"value\":[],\"nextLink\":\"https://kv-qday-main.vault.azure.net/certificates?api-version=2026-04-01&$skiptoken=page2\"}"));
        var reader = new KeyVaultCertificateReader(harness.CreateClients());

        var result = await reader.ReadAsync(CertificateFixtures.MainVault(), NullLogger.Instance, TestContext.Current.CancellationToken);

        Assert.True(result.Completed);
        Assert.Equal([Leaf], result.Assets.Select(asset => asset.Name));
        Assert.Single(harness.Handler.Requests, request => request.Authenticated && IsPage2(request));
    }

    [Fact]
    public async Task The_resource_graph_client_does_not_ask_for_the_second_page_once_the_caller_cancelled_while_the_first_was_answered()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        harness.Handler.Override(
            IsGraph,
            _ =>
            {
                source.Cancel();
                return FixtureReplayHandler.JsonResponse(
                    HttpStatusCode.OK,
                    "{\"totalRecords\":2,\"count\":1,\"data\":[{\"name\":\"row\"}],\"facets\":[],\"resultTruncated\":\"false\",\"$skipToken\":\"token-of-page-2\"}");
            });
        var client = new ResourceGraphClient(new TenantCache(harness.CreateClients().ArmClient), null);

        await Assert.ThrowsAsync<OperationCanceledException>(() => client.QueryAsync(ResourceGraphQueries.Vaults, [CertificateFixtures.SubscriptionId], source.Token));

        Assert.Single(harness.Handler.Requests, IsGraph);
    }
}

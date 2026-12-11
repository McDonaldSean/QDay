// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Text.Json;

using Azure;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

public class ResourceGraphClientTests
{
    private const string OtherSubscription = "00000000-0000-0000-0000-00000000dead";
    private static readonly string[] MainSubscription = [CertificateFixtures.SubscriptionId];
    private static readonly string[] Pages = ["graph-vaults-page1", "graph-vaults-page2", "graph-vaults-page3"];

    private static bool IsGraph(RecordedRequest request) => request.Method == "POST" && request.Url.AbsolutePath == "/providers/Microsoft.ResourceGraph/resources";

    private static ResourceGraphClient CreateClient(AzureTestHarness harness, int? pageSize = null) =>
        new(new TenantCache(harness.CreateClients().ArmClient), pageSize);

    private static string[] Names(ResourceGraphRows result) => [.. result.Rows.Select(row => row.GetProperty("name").GetString()!)];

    private static string Page(string rowName, string? skipToken, string truncated = "false") =>
        "{\"totalRecords\":9,\"count\":1,\"data\":[{\"name\":\"" + rowName + "\"}],\"facets\":[],\"resultTruncated\":\"" + truncated + "\""
        + (skipToken is null ? string.Empty : ",\"$skipToken\":\"" + skipToken + "\"") + "}";

    [Fact]
    public async Task One_page_returns_every_vault_of_the_subscription()
    {
        using var harness = new AzureTestHarness();

        var result = await CreateClient(harness).QueryAsync(ResourceGraphQueries.Vaults, MainSubscription, TestContext.Current.CancellationToken);

        Assert.Equal(FixtureJson.Rows("graph-vaults-all").EnumerateArray().Select(row => row.GetProperty("name").GetString()), Names(result));
        Assert.Equal(5, result.Rows.Count);
        Assert.False(result.Truncated);
        Assert.Equal(1, harness.Handler.Requests.Count(IsGraph));
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task Three_pages_of_two_are_followed_to_the_end()
    {
        using var harness = new AzureTestHarness();

        var result = await CreateClient(harness, pageSize: 2).QueryAsync(ResourceGraphQueries.Vaults, MainSubscription, TestContext.Current.CancellationToken);

        var expected = Pages
            .SelectMany(fixture => FixtureJson.Rows(fixture).EnumerateArray().Select(row => row.GetProperty("id").GetString()))
            .ToArray();
        Assert.Equal(expected, result.Rows.Select(row => row.GetProperty("id").GetString()));
        Assert.Equal(5, result.Rows.Count);
        Assert.False(result.Truncated);
        Assert.Equal(3, harness.Handler.Requests.Count(IsGraph));
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task Two_subscriptions_go_in_one_query_and_the_unseen_one_adds_nothing()
    {
        using var harness = new AzureTestHarness();

        var result = await CreateClient(harness).QueryAsync(ResourceGraphQueries.Vaults, [CertificateFixtures.SubscriptionId, OtherSubscription], TestContext.Current.CancellationToken);

        Assert.Equal(5, result.Rows.Count);
        Assert.All(result.Rows, row => Assert.Equal(CertificateFixtures.SubscriptionId, row.GetProperty("subscriptionId").GetString()));
        Assert.Equal(1, harness.Handler.Requests.Count(IsGraph));
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task A_management_group_is_queried_with_managementGroups()
    {
        using var harness = new AzureTestHarness();

        var result = await CreateClient(harness).QueryManagementGroupAsync(ResourceGraphQueries.Subscriptions, "22222222-2222-2222-2222-222222222222", TestContext.Current.CancellationToken);

        var row = Assert.Single(result.Rows);
        Assert.Equal(CertificateFixtures.SubscriptionId, row.GetProperty("subscriptionId").GetString());
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task A_service_failure_is_the_sdk_exception_unchanged()
    {
        using var harness = new AzureTestHarness();

        var exception = await Assert.ThrowsAsync<RequestFailedException>(() =>
            CreateClient(harness).QueryManagementGroupAsync(ResourceGraphQueries.Subscriptions, "qday-does-not-exist", TestContext.Current.CancellationToken));

        Assert.Equal(400, exception.Status);
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task A_repeated_token_stops_the_paging_and_flags_truncation()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsGraph, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, Page("row", "same-token")));

        var result = await CreateClient(harness).QueryAsync(ResourceGraphQueries.Vaults, MainSubscription, TestContext.Current.CancellationToken);

        Assert.True(result.Truncated);
        Assert.Equal(2, harness.Handler.Requests.Count(IsGraph));
    }

    [Fact]
    public async Task A_truncated_result_without_a_token_flags_truncation()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsGraph, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, Page("row", null, truncated: "true")));

        var result = await CreateClient(harness).QueryAsync(ResourceGraphQueries.Vaults, MainSubscription, TestContext.Current.CancellationToken);

        Assert.True(result.Truncated);
        Assert.Equal(["row"], Names(result));
    }

    [Fact]
    public async Task Data_that_is_not_an_array_is_invalid()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsGraph, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{\"totalRecords\":1,\"count\":1,\"data\":{\"columns\":[],\"rows\":[]},\"resultTruncated\":\"false\"}"));

        await Assert.ThrowsAsync<InvalidDataException>(() => CreateClient(harness).QueryAsync(ResourceGraphQueries.Vaults, MainSubscription, TestContext.Current.CancellationToken));
    }

    // A1 (f): a service that answers a new skip token for ever. The loop stops after MaxPages pages and returns what it read, marked as truncated. The handler gives a new token to every
    // request, and ends the answer (no token, not truncated) only after the limit by a margin, so that a loop without the limit ends this test with a failed assertion and not with a hang.
    [Fact]
    public async Task A_service_that_gives_a_new_skip_token_for_ever_is_read_for_the_most_pages_and_the_answer_is_truncated()
    {
        using var harness = new AzureTestHarness();
        var requests = 0;
        harness.Handler.Override(
            IsGraph,
            _ =>
            {
                var number = Interlocked.Increment(ref requests);
                return FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, Page("row-" + number, number < ResourceGraphClient.MaxPages + 10 ? "token-" + number : null));
            });

        var result = await CreateClient(harness, pageSize: 1).QueryAsync(ResourceGraphQueries.Vaults, MainSubscription, TestContext.Current.CancellationToken);

        Assert.Equal(ResourceGraphClient.MaxPages, harness.Handler.Requests.Count(IsGraph));
        Assert.Equal(ResourceGraphClient.MaxPages, result.Rows.Count);
        Assert.Equal("row-1", Names(result)[0]);
        Assert.Equal("row-" + ResourceGraphClient.MaxPages, Names(result)[^1]);
        Assert.True(result.Truncated);
    }

    // GAP: the limit is the 1,000 pages that the documentation of the scanner names.
    [Fact]
    public void The_most_pages_that_one_query_reads_is_one_thousand()
    {
        Assert.Equal(1000, ResourceGraphClient.MaxPages);
    }

    // The limit does not cut a query that ends by itself: a list of exactly MaxPages pages, the last one without a skip token, is complete.
    [Fact]
    public async Task A_query_of_exactly_the_most_pages_that_ends_by_itself_is_not_truncated()
    {
        using var harness = new AzureTestHarness();
        var requests = 0;
        harness.Handler.Override(
            IsGraph,
            _ =>
            {
                var number = Interlocked.Increment(ref requests);
                return FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, Page("row-" + number, number < ResourceGraphClient.MaxPages ? "token-" + number : null));
            });

        var result = await CreateClient(harness, pageSize: 1).QueryAsync(ResourceGraphQueries.Vaults, MainSubscription, TestContext.Current.CancellationToken);

        Assert.Equal(ResourceGraphClient.MaxPages, result.Rows.Count);
        Assert.False(result.Truncated);
    }

    [Fact]
    public async Task The_rows_stay_readable_after_the_response_is_gone()
    {
        using var harness = new AzureTestHarness();

        var result = await CreateClient(harness).QueryAsync(ResourceGraphQueries.Subscriptions, MainSubscription, TestContext.Current.CancellationToken);

        var row = Assert.Single(result.Rows);
        Assert.Equal(JsonValueKind.Object, row.ValueKind);
        Assert.Equal("QDay Fixture Subscription", row.GetProperty("name").GetString());
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Text;
using System.Text.Json;

namespace QDay.Azure.Tests;

public class FixtureReplayHandlerTests
{
    private const string Graph = "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01";
    private const string Sub = "11111111-1111-1111-1111-111111111111";

    public static TheoryData<string> FixtureNames
    {
        get
        {
            var data = new TheoryData<string>();
            foreach (var (name, _) in AzureFixtures.All())
            {
                data.Add(name);
            }

            return data;
        }
    }

    private static HttpRequestMessage Get(string url, bool authenticated = true)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, url);
        if (authenticated)
        {
            request.Headers.TryAddWithoutValidation("Authorization", "Bearer fake-token-for-tests");
        }

        return request;
    }

    private static HttpRequestMessage Post(string url, string json, bool authenticated = true)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
        if (authenticated)
        {
            request.Headers.TryAddWithoutValidation("Authorization", "Bearer fake-token-for-tests");
        }

        return request;
    }

    private static string GraphBody(string[]? subscriptions = null, string[]? managementGroups = null, string? query = null, string? options = null)
    {
        var parts = new List<string>();
        if (subscriptions is not null)
        {
            parts.Add($"\"subscriptions\":[{string.Join(',', subscriptions.Select(s => $"\"{s}\""))}]");
        }

        if (managementGroups is not null)
        {
            parts.Add($"\"managementGroups\":[{string.Join(',', managementGroups.Select(s => $"\"{s}\""))}]");
        }

        parts.Add($"\"query\":{JsonSerializer.Serialize(query ?? ResourceGraphQueriesText.Vaults)}");
        parts.Add($"\"options\":{{{options ?? "\"resultFormat\":\"objectArray\""}}}");
        return "{" + string.Join(',', parts) + "}";
    }

    private static async Task<string> BodyOf(HttpResponseMessage response) => await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

    private static async Task<int> RowCountAsync(HttpResponseMessage response)
    {
        using var document = JsonDocument.Parse(await BodyOf(response));
        return document.RootElement.GetProperty("data").GetArrayLength();
    }

    [Fact]
    public async Task A_matching_request_gets_the_recorded_status_headers_and_body()
    {
        using var handler = new FixtureReplayHandler();
        using var http = new HttpClient(handler, disposeHandler: false);

        using var response = await http.SendAsync(Get("https://management.azure.com/subscriptions?api-version=2022-12-01"), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal("utf-8", response.Content.Headers.ContentType?.CharSet);
        Assert.Contains("QDay Fixture Subscription", await BodyOf(response), StringComparison.Ordinal);
        var seen = Assert.Single(handler.Requests);
        Assert.Equal("arm-subscriptions", seen.Fixture);
        Assert.True(seen.Authenticated);
        Assert.Empty(handler.Unmatched);
    }

    [Fact]
    public async Task The_recorded_headers_are_served()
    {
        using var handler = new FixtureReplayHandler();
        using var http = new HttpClient(handler, disposeHandler: false);

        using var response = await http.SendAsync(
            Get("https://kv-qday-main.vault.azure.net/certificates?api-version=2026-04-01&includePending=false", authenticated: false),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.StartsWith("Bearer", Assert.Single(response.Headers.WwwAuthenticate).ToString(), StringComparison.Ordinal);
        Assert.Contains("resource=\"https://vault.azure.net\"", Assert.Single(response.Headers.WwwAuthenticate).ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_unmatched_request_throws_names_the_request_and_is_listed()
    {
        using var handler = new FixtureReplayHandler();
        using var http = new HttpClient(handler, disposeHandler: false);

        var exception = await Assert.ThrowsAsync<FixtureNotFoundException>(
            async () => await http.SendAsync(Get("https://management.azure.com/subscriptions/not-recorded?api-version=2022-12-01"), TestContext.Current.CancellationToken));

        Assert.Contains("GET", exception.Message, StringComparison.Ordinal);
        Assert.Contains("https://management.azure.com/subscriptions/not-recorded?api-version=2022-12-01", exception.Message, StringComparison.Ordinal);
        Assert.Contains("Record the sandbox again", exception.Message, StringComparison.Ordinal);
        var unmatched = Assert.Single(handler.Unmatched);
        Assert.Null(unmatched.Fixture);
        Assert.Single(handler.Requests);
    }

    [Theory]
    [InlineData("https://MANAGEMENT.azure.com:443/subscriptions?api-version=2022-12-01", true, true)]
    [InlineData("https://management.azure.com/subscriptions?api-version=2022-12-01", false, false)]
    [InlineData("https://management.azure.com/Subscriptions?api-version=2022-12-01", true, false)]
    [InlineData("https://management.azure.com/subscriptions/?api-version=2022-12-01", true, false)]
    [InlineData("https://management.azure.com/subscriptions?api-version=2022-12-02", true, false)]
    [InlineData("https://management.azure.com/subscriptions?api-version=2022-12-01&x=1", true, false)]
    [InlineData("https://management.azure.com:8443/subscriptions?api-version=2022-12-01", true, false)]
    [InlineData("http://management.azure.com/subscriptions?api-version=2022-12-01", true, false)]
    [InlineData("https://management.azure.com/subscriptions", true, false)]
    public async Task Matching_normalizes_scheme_host_and_port_and_compares_the_path_and_the_flag_exactly(string url, bool authenticated, bool matches)
    {
        using var handler = new FixtureReplayHandler();
        using var http = new HttpClient(handler, disposeHandler: false);

        var outcome = await Record.ExceptionAsync(async () => (await http.SendAsync(Get(url, authenticated), TestContext.Current.CancellationToken)).Dispose());

        if (matches)
        {
            Assert.Null(outcome);
            Assert.Equal("arm-subscriptions", Assert.Single(handler.Requests).Fixture);
        }
        else
        {
            Assert.IsType<FixtureNotFoundException>(outcome);
            Assert.Single(handler.Unmatched);
        }
    }

    [Fact]
    public async Task The_order_of_the_query_does_not_matter_and_it_is_compared_decoded()
    {
        using var handler = new FixtureReplayHandler();
        using var http = new HttpClient(handler, disposeHandler: false);

        using var reordered = await http.SendAsync(
            Get("https://kv-qday-main.vault.azure.net/certificates?includePending=false&api-version=2026-04-01"),
            TestContext.Current.CancellationToken);
        using var decoded = await http.SendAsync(
            Get("https://kv-qday-main.vault.azure.net:443/certificates?api-version=2026-04-01&%24skiptoken=fixture-skiptoken-kv-1&maxresults=5"),
            TestContext.Current.CancellationToken);

        Assert.Equal(["kv-main-list", "kv-main-list-page2"], handler.Requests.Select(r => r.Fixture));
    }

    [Fact]
    public async Task An_alias_serves_the_response_of_one_fixture_for_the_request_of_another()
    {
        using var handler = new FixtureReplayHandler();
        handler.Alias("kv-main-list", "kv-main-list-page1");
        using var http = new HttpClient(handler, disposeHandler: false);

        using var response = await http.SendAsync(
            Get("https://kv-qday-main.vault.azure.net/certificates?api-version=2026-04-01&includePending=false"),
            TestContext.Current.CancellationToken);

        using var body = JsonDocument.Parse(await BodyOf(response));
        Assert.Equal(5, body.RootElement.GetProperty("value").GetArrayLength());
        Assert.Contains("fixture-skiptoken-kv-1", body.RootElement.GetProperty("nextLink").GetString(), StringComparison.Ordinal);
        Assert.Equal("kv-main-list-page1", Assert.Single(handler.Requests).Fixture);
    }

    [Fact]
    public void An_alias_to_an_unknown_fixture_is_refused()
    {
        using var handler = new FixtureReplayHandler();

        Assert.Throws<ArgumentException>(() => handler.Alias("kv-main-list", "no-such-fixture"));
        Assert.Throws<ArgumentException>(() => handler.Alias("no-such-fixture", "kv-main-list"));
    }

    [Fact]
    public async Task An_override_is_checked_before_the_fixtures_and_is_not_a_fixture()
    {
        using var handler = new FixtureReplayHandler();
        handler.Override(
            r => r.Authenticated && r.Url.AbsolutePath == "/subscriptions",
            _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.TooManyRequests, """{"error":{"code":"TooManyRequests"}}"""));
        using var http = new HttpClient(handler, disposeHandler: false);

        using var overridden = await http.SendAsync(Get("https://management.azure.com/subscriptions?api-version=2022-12-01"), TestContext.Current.CancellationToken);
        using var fixture = await http.SendAsync(Get("https://management.azure.com/tenants?api-version=2022-12-01"), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.TooManyRequests, overridden.StatusCode);
        Assert.Equal(HttpStatusCode.OK, fixture.StatusCode);
        Assert.Equal([null, "arm-tenants"], handler.Requests.Select(r => r.Fixture));
        Assert.Empty(handler.Unmatched);
    }

    [Fact]
    public async Task The_first_matching_override_wins_and_one_can_throw()
    {
        using var handler = new FixtureReplayHandler();
        handler.Override(_ => true, _ => throw new HttpRequestException(HttpRequestError.ConnectionError, "simulated"));
        handler.Override(_ => true, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{}"));
        using var http = new HttpClient(handler, disposeHandler: false);

        var exception = await Assert.ThrowsAsync<HttpRequestException>(
            async () => await http.SendAsync(Get("https://management.azure.com/tenants?api-version=2022-12-01"), TestContext.Current.CancellationToken));

        Assert.Equal(HttpRequestError.ConnectionError, exception.HttpRequestError);
    }

    [Fact]
    public async Task An_override_does_not_answer_the_request_without_authorization_to_a_vault_with_a_challenge()
    {
        const string list = "https://kv-qday-main.vault.azure.net/certificates?api-version=2026-04-01&includePending=false";
        using var handler = new FixtureReplayHandler();
        handler.Override(_ => true, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{\"value\":[]}"));
        using var http = new HttpClient(handler, disposeHandler: false);

        using var first = await http.SendAsync(Get(list, authenticated: false), TestContext.Current.CancellationToken);
        using var second = await http.SendAsync(Get(list), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, first.StatusCode);
        Assert.Equal(HttpStatusCode.OK, second.StatusCode);
        Assert.Equal(["kv-main-challenge", null], handler.Requests.Select(r => r.Fixture));
        Assert.Equal([false, true], handler.Requests.Select(r => r.Authenticated));
    }

    [Fact]
    public async Task An_override_answers_a_request_without_authorization_to_a_host_that_has_no_challenge()
    {
        using var handler = new FixtureReplayHandler();
        handler.Override(r => r.Url.IdnHost == "kv-of-this-test.vault.azure.net", _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{\"value\":[]}"));
        using var http = new HttpClient(handler, disposeHandler: false);

        using var response = await http.SendAsync(
            Get("https://kv-of-this-test.vault.azure.net/certificates?api-version=2026-04-01", authenticated: false),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var seen = Assert.Single(handler.Requests);
        Assert.Null(seen.Fixture);
        Assert.False(seen.Authenticated);
    }

    [Theory]
    [InlineData("kv-qday-main", "/certificates", "kv-main-challenge")]
    [InlineData("kv-qday-main", "/certificates/some-other-path", "kv-main-challenge")]
    [InlineData("kv-qday-main", "/anything/at/all", "kv-main-challenge")]
    [InlineData("kv-qday-rbac", "/certificates/x", "kv-rbac-challenge")]
    [InlineData("kv-qday-policy", "/certificates", "kv-policy-challenge")]
    [InlineData("kv-qday-firewall", "/certificates", "kv-firewall-challenge")]
    [InlineData("kv-qday-private", "/certificates", "kv-private-challenge")]
    public async Task A_request_without_authorization_to_a_vault_with_a_challenge_gets_the_challenge(string vault, string path, string challenge)
    {
        using var handler = new FixtureReplayHandler();
        using var http = new HttpClient(handler, disposeHandler: false);

        using var response = await http.SendAsync(Get($"https://{vault}.vault.azure.net{path}?api-version=2026-04-01", authenticated: false), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.NotEmpty(response.Headers.WwwAuthenticate);
        Assert.Equal(challenge, Assert.Single(handler.Requests).Fixture);
    }

    [Fact]
    public async Task The_challenge_rule_does_not_apply_to_other_hosts_or_to_authenticated_requests()
    {
        using var handler = new FixtureReplayHandler();
        using var http = new HttpClient(handler, disposeHandler: false);

        await Assert.ThrowsAsync<FixtureNotFoundException>(
            async () => await http.SendAsync(Get("https://management.azure.com/subscriptions?api-version=2022-12-01", authenticated: false), TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<FixtureNotFoundException>(
            async () => await http.SendAsync(Get("https://kv-qday-main.vault.azure.net/anything?api-version=2026-04-01"), TestContext.Current.CancellationToken));

        Assert.Equal(2, handler.Unmatched.Count);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_vault_that_does_not_resolve_fails_with_a_name_resolution_error(bool authenticated)
    {
        using var handler = new FixtureReplayHandler();
        using var http = new HttpClient(handler, disposeHandler: false);

        var exception = await Assert.ThrowsAsync<HttpRequestException>(
            async () => await http.SendAsync(
                Get("https://kv-qday-missing.vault.azure.net/certificates?api-version=2026-04-01&includePending=false", authenticated),
                TestContext.Current.CancellationToken));

        Assert.Equal(HttpRequestError.NameResolutionError, exception.HttpRequestError);
        Assert.Equal("kv-missing-host", Assert.Single(handler.Requests).Fixture);
        Assert.Empty(handler.Unmatched);
    }

    [Theory]
    [InlineData(null, 5)]
    [InlineData("\"$top\":2", 2)]
    [InlineData("\"$top\":2,\"$skipToken\":\"fixture-skiptoken-graph-1\"", 2)]
    [InlineData("\"$top\":2,\"$skipToken\":\"fixture-skiptoken-graph-2\"", 1)]
    public async Task A_graph_post_gets_the_page_its_body_asks_for(string? paging, int expectedRows)
    {
        using var handler = new FixtureReplayHandler();
        using var http = new HttpClient(handler, disposeHandler: false);
        var options = paging is null ? null : "\"resultFormat\":\"objectArray\"," + paging;

        using var response = await http.SendAsync(Post(Graph, GraphBody([Sub], options: options)), TestContext.Current.CancellationToken);

        Assert.Equal(expectedRows, await RowCountAsync(response));
    }

    [Fact]
    public async Task The_graph_body_picks_the_fixture_by_paging_options()
    {
        using var handler = new FixtureReplayHandler();
        using var http = new HttpClient(handler, disposeHandler: false);

        using (await http.SendAsync(Post(Graph, GraphBody([Sub])), TestContext.Current.CancellationToken))
        {
        }

        using (await http.SendAsync(Post(Graph, GraphBody([Sub], options: "\"resultFormat\":\"objectArray\",\"$top\":2")), TestContext.Current.CancellationToken))
        {
        }

        using (await http.SendAsync(
            Post(Graph, GraphBody([Sub], options: "\"$skipToken\":\"fixture-skiptoken-graph-1\",\"$top\":2,\"resultFormat\":\"objectArray\"")),
            TestContext.Current.CancellationToken))
        {
        }

        Assert.Equal(["graph-vaults-all", "graph-vaults-page1", "graph-vaults-page2"], handler.Requests.Select(r => r.Fixture));
    }

    [Fact]
    public async Task The_graph_scopes_are_compared_as_sets_ignoring_case_and_order()
    {
        using var handler = new FixtureReplayHandler();
        using var http = new HttpClient(handler, disposeHandler: false);

        using (await http.SendAsync(Post(Graph, GraphBody(["00000000-0000-0000-0000-00000000DEAD", Sub])), TestContext.Current.CancellationToken))
        {
        }

        using (await http.SendAsync(
            Post(Graph, GraphBody(managementGroups: ["22222222-2222-2222-2222-222222222222"], query: ResourceGraphQueriesText.Subscriptions)),
            TestContext.Current.CancellationToken))
        {
        }

        Assert.Equal(["graph-vaults-batch", "graph-subscriptions-mg"], handler.Requests.Select(r => r.Fixture));
    }

    [Theory]
    [InlineData("other-query")]
    [InlineData("other-subscription")]
    [InlineData("scope-and-group")]
    [InlineData("table-format")]
    [InlineData("no-format")]
    [InlineData("other-skiptoken")]
    [InlineData("not-json")]
    [InlineData("no-body")]
    [InlineData("unauthenticated")]
    public async Task A_graph_post_that_differs_in_the_body_is_unmatched(string difference)
    {
        using var handler = new FixtureReplayHandler();
        using var http = new HttpClient(handler, disposeHandler: false);
        var request = difference switch
        {
            "other-query" => Post(Graph, GraphBody([Sub], query: ResourceGraphQueriesText.Vaults + " ")),
            "other-subscription" => Post(Graph, GraphBody(["33333333-3333-3333-3333-333333333333"])),
            "scope-and-group" => Post(Graph, GraphBody([Sub], ["22222222-2222-2222-2222-222222222222"])),
            "table-format" => Post(Graph, GraphBody([Sub], options: "\"resultFormat\":\"table\"")),
            "no-format" => Post(Graph, GraphBody([Sub], options: "\"$top\":5")),
            "other-skiptoken" => Post(Graph, GraphBody([Sub], options: "\"resultFormat\":\"objectArray\",\"$top\":2,\"$skipToken\":\"other\"")),
            "not-json" => Post(Graph, "{ not json"),
            "no-body" => new HttpRequestMessage(HttpMethod.Post, Graph),
            _ => Post(Graph, GraphBody([Sub]), authenticated: false),
        };

        await Assert.ThrowsAsync<FixtureNotFoundException>(async () => await http.SendAsync(request, TestContext.Current.CancellationToken));

        Assert.Single(handler.Unmatched);
    }

    [Fact]
    public async Task Concurrent_requests_are_all_answered_and_recorded()
    {
        using var handler = new FixtureReplayHandler();
        using var http = new HttpClient(handler, disposeHandler: false);

        var responses = await Task.WhenAll(Enumerable.Range(0, 50).Select(async i =>
        {
            var url = i % 2 == 0
                ? "https://management.azure.com/subscriptions?api-version=2022-12-01"
                : "https://management.azure.com/tenants?api-version=2022-12-01";
            using var response = await http.SendAsync(Get(url), TestContext.Current.CancellationToken);
            return (int)response.StatusCode;
        }));

        Assert.All(responses, status => Assert.Equal(200, status));
        Assert.Equal(50, handler.Requests.Count);
        Assert.Equal(25, handler.Requests.Count(r => r.Fixture == "arm-subscriptions"));
        Assert.Empty(handler.Unmatched);
    }

    [Theory]
    [MemberData(nameof(FixtureNames))]
    public async Task Every_fixture_matches_its_own_request_and_no_other(string name)
    {
        using var handler = new FixtureReplayHandler();
        using var http = new HttpClient(handler, disposeHandler: false);
        var root = FixtureJson.Root(name);
        var recorded = root.GetProperty("request");
        var request = new HttpRequestMessage(new HttpMethod(recorded.GetProperty("method").GetString()!), recorded.GetProperty("url").GetString());
        if (recorded.GetProperty("authenticated").GetBoolean())
        {
            request.Headers.TryAddWithoutValidation("Authorization", "Bearer fake-token-for-tests");
        }

        if (recorded.TryGetProperty("body", out var body))
        {
            request.Content = new StringContent(body.GetRawText(), Encoding.UTF8, "application/json");
        }

        if (root.TryGetProperty("failure", out var failure))
        {
            var exception = await Assert.ThrowsAsync<HttpRequestException>(async () => await http.SendAsync(request, TestContext.Current.CancellationToken));
            Assert.Equal(failure.GetString(), exception.HttpRequestError.ToString());
        }
        else
        {
            using var response = await http.SendAsync(request, TestContext.Current.CancellationToken);
            Assert.Equal(root.GetProperty("response").GetProperty("status").GetInt32(), (int)response.StatusCode);
        }

        Assert.Equal(name, Assert.Single(handler.Requests).Fixture);
        Assert.Empty(handler.Unmatched);
    }

    // The key fixtures: the SDK sends /keys/ for the first page and /keys/{name}/ for one key, and the recordings hold /keys and /keys/{name}.
    [Theory]
    [InlineData("https://kv-qday-main.vault.azure.net/keys?api-version=2026-04-01", "kv-main-keys-list")]
    [InlineData("https://kv-qday-main.vault.azure.net/keys/?api-version=2026-04-01", "kv-main-keys-list")]
    [InlineData("https://kv-qday-main.vault.azure.net/keys/key-rsa2048-wrap?api-version=2026-04-01", "kv-main-keys-get-key-rsa2048-wrap")]
    [InlineData("https://kv-qday-main.vault.azure.net/keys/key-rsa2048-wrap/?api-version=2026-04-01", "kv-main-keys-get-key-rsa2048-wrap")]
    public async Task A_key_request_with_or_without_the_trailing_slash_of_the_sdk_gets_the_recorded_answer(string url, string fixture)
    {
        using var handler = new FixtureReplayHandler();
        using var http = new HttpClient(handler, disposeHandler: false);

        using var response = await http.SendAsync(Get(url), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(fixture, Assert.Single(handler.Requests).Fixture);
        Assert.Empty(handler.Unmatched);
    }

    [Theory]
    [InlineData("https://kv-qday-main.vault.azure.net/keys/key-rsa2048-wrap//?api-version=2026-04-01")]
    [InlineData("https://kv-qday-main.vault.azure.net/keys/not-recorded/?api-version=2026-04-01")]
    [InlineData("https://kv-qday-main.vault.azure.net/Keys/?api-version=2026-04-01")]
    [InlineData("https://kv-qday-main.vault.azure.net/certificates/?api-version=2026-04-01")]
    public async Task A_key_request_that_the_recordings_do_not_hold_is_not_matched_by_the_slash_bridge(string url)
    {
        using var handler = new FixtureReplayHandler();
        using var http = new HttpClient(handler, disposeHandler: false);

        await Assert.ThrowsAsync<FixtureNotFoundException>(async () => await http.SendAsync(Get(url), TestContext.Current.CancellationToken));

        Assert.Single(handler.Unmatched);
    }

    [Fact]
    public async Task The_challenge_of_the_first_request_is_the_one_of_the_client_that_asked()
    {
        using var handler = new FixtureReplayHandler();
        using var http = new HttpClient(handler, disposeHandler: false);

        using var keys = await http.SendAsync(Get("https://kv-qday-main.vault.azure.net/keys/?api-version=2026-04-01", authenticated: false), TestContext.Current.CancellationToken);
        using var certificates = await http.SendAsync(Get("https://kv-qday-main.vault.azure.net/certificates?api-version=2026-04-01&includePending=false", authenticated: false), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, keys.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, certificates.StatusCode);
        Assert.Equal(["kv-main-keys-challenge", "kv-main-challenge"], handler.Requests.Select(request => request.Fixture));
    }

    // The Resource Graph queries as the fixtures recorded them, so that these tests do not depend on the product's constants.
    private static class ResourceGraphQueriesText
    {
        public static string Vaults { get; } = FixtureJson.Query("graph-vaults-all");

        public static string Subscriptions { get; } = FixtureJson.Query("graph-subscriptions");
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Net;

namespace QDay.Azure.Tests;

/// <summary>Requests, answers and rows that the tests of the provider, the run cache and the analyzer have in common.</summary>
internal static class EngineTestHelpers
{
    public const string Subscription = CertificateFixtures.SubscriptionId;
    public const string MissingSubscription = "00000000-0000-0000-0000-00000000dead";
    public const string ManagementGroup = "22222222-2222-2222-2222-222222222222";
    public const string MissingManagementGroup = "qday-does-not-exist";

    public static readonly string[] AllVaultNames = ["kv-qday-main", "kv-qday-private", "kv-qday-rbac", "kv-qday-policy", "kv-qday-firewall"];

    /// <summary>Whether the request is the Resource Graph query (the one POST that is allowed).</summary>
    public static bool IsGraph(RecordedRequest request) => request.Method == "POST" && request.Url.AbsolutePath == "/providers/Microsoft.ResourceGraph/resources";

    /// <summary>Whether the request is a Resource Graph query over vaults (it names subscriptions) and not over subscriptions of a management group.</summary>
    public static bool IsVaultQuery(RecordedRequest request) => IsGraph(request) && request.Body is { } body && body.Contains("microsoft.keyvault/vaults", StringComparison.Ordinal);

    /// <summary>Whether the request is the Resource Graph query over the subscriptions of a management group.</summary>
    public static bool IsSubscriptionQuery(RecordedRequest request) => IsGraph(request) && request.Body is { } body && body.Contains("microsoft.resources/subscriptions", StringComparison.Ordinal);

    public static bool IsTenantList(RecordedRequest request) => request.Method == "GET" && request.Url.AbsolutePath == "/tenants";

    public static bool IsSubscriptionList(RecordedRequest request) => request.Method == "GET" && request.Url.AbsolutePath == "/subscriptions";

    public static bool IsSubscriptionGet(RecordedRequest request, string id) => request.Method == "GET" && request.Url.AbsolutePath == "/subscriptions/" + id;

    public static bool IsManagementHost(RecordedRequest request) => request.Url.IdnHost == "management.azure.com";

    public static bool IsVaultList(RecordedRequest request) => request.Method == "GET" && request.Url.AbsolutePath == "/certificates" && request.Url.IdnHost.EndsWith(".vault.azure.net", StringComparison.Ordinal);

    /// <summary>Builds the answer of Resource Graph: a page of rows.</summary>
    public static HttpResponseMessage GraphAnswer(IEnumerable<string> rows, string? skipToken = null, bool truncated = false)
    {
        var list = rows.ToArray();
        var count = list.Length.ToString(CultureInfo.InvariantCulture);
        var token = skipToken is null ? string.Empty : ",\"$skipToken\":\"" + skipToken + "\"";
        return FixtureReplayHandler.JsonResponse(
            HttpStatusCode.OK,
            "{\"totalRecords\":" + count + ",\"count\":" + count + ",\"data\":[" + string.Join(",", list) + "],\"facets\":[],\"resultTruncated\":\"" + (truncated ? "true" : "false") + "\"" + token + "}");
    }

    /// <summary>One row of the vault query for a vault of the fixture subscription. <paramref name="vaultUri"/> null gives a row without a usable URI.</summary>
    public static string VaultRow(string name, string? vaultUri, string subscriptionId = Subscription) =>
        "{\"id\":\"/subscriptions/" + subscriptionId + "/resourceGroups/rg-qday-sandbox/providers/Microsoft.KeyVault/vaults/" + name + "\","
        + "\"name\":\"" + name + "\",\"location\":\"westus\",\"resourceGroup\":\"rg-qday-sandbox\",\"subscriptionId\":\"" + subscriptionId + "\","
        + "\"tenantId\":\"" + CertificateFixtures.TenantId + "\",\"vaultUri\":" + (vaultUri is null ? "\"\"" : "\"" + vaultUri + "\"") + ","
        + "\"enableRbacAuthorization\":1,\"publicNetworkAccess\":\"Enabled\",\"networkDefaultAction\":\"Allow\"}";

    /// <summary>One row of the subscription query.</summary>
    public static string SubscriptionRow(string subscriptionId, string name = "QDay Fixture Subscription") =>
        "{\"subscriptionId\":\"" + subscriptionId + "\",\"name\":\"" + name + "\",\"tenantId\":\"" + CertificateFixtures.TenantId + "\",\"state\":\"Enabled\"}";

    /// <summary>The five rows that the fixture <c>graph-vaults-all</c> recorded, as JSON text.</summary>
    public static IReadOnlyList<string> FixtureVaultRows() => [.. FixtureJson.Rows("graph-vaults-all").EnumerateArray().Select(row => row.GetRawText())];

    /// <summary>The list of subscriptions as the Resource Manager answers it: the given entries and an optional link to the next page.</summary>
    public static HttpResponseMessage SubscriptionListAnswer(IEnumerable<string> entries, string? nextLink = null) =>
        FixtureReplayHandler.JsonResponse(
            HttpStatusCode.OK,
            "{\"value\":[" + string.Join(",", entries) + "]" + (nextLink is null ? string.Empty : ",\"nextLink\":\"" + nextLink + "\"") + "}");

    /// <summary>One entry of the list of subscriptions.</summary>
    public static string SubscriptionEntry(string subscriptionId, string displayName = "QDay Fixture Subscription", string? tenantId = CertificateFixtures.TenantId) =>
        "{\"id\":\"/subscriptions/" + subscriptionId + "\",\"subscriptionId\":\"" + subscriptionId + "\",\"displayName\":\"" + displayName + "\","
        + (tenantId is null ? string.Empty : "\"tenantId\":\"" + tenantId + "\",") + "\"state\":\"Enabled\"}";

    /// <summary>A challenge for a vault host. The client's own check accepts <c>resource="https://azure.net"</c> (a parent domain of the vault host); the credential wrapper does not.</summary>
    public static HttpResponseMessage Challenge(string parameters)
    {
        var response = FixtureReplayHandler.JsonResponse(HttpStatusCode.Unauthorized, "{\"error\":{\"code\":\"Unauthorized\",\"message\":\"AKV10000: Request is missing a Bearer or PoP token.\"}}");
        response.Headers.TryAddWithoutValidation(
            "WWW-Authenticate",
            "Bearer authorization=\"https://login.microsoftonline.com/" + CertificateFixtures.TenantId + "\", " + parameters);
        return response;
    }
}

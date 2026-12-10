// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Text.RegularExpressions;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>What the recorded vault <c>kv-qday-main</c> holds, read from the fixtures, and helpers that the reader and scanner tests share.</summary>
internal static partial class CertificateFixtures
{
    public const string SubscriptionId = "11111111-1111-1111-1111-111111111111";
    public const string TenantId = "22222222-2222-2222-2222-222222222222";
    public const string MainHost = "kv-qday-main.vault.azure.net";
    public const string MainArmId = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-qday-main/providers/Microsoft.KeyVault/vaults/kv-qday-main";

    public static Uri MainVaultUri { get; } = new("https://kv-qday-main.vault.azure.net/");

    /// <summary>Returns the certificate names of <c>kv-qday-main</c>, in the order the recorded list has them.</summary>
    public static IReadOnlyList<string> MainNames() =>
        [.. FixtureJson.Root("kv-main-list").GetProperty("response").GetProperty("body").GetProperty("value").EnumerateArray().Select(item => LastSegment(item.GetProperty("id").GetString()!))];

    /// <summary>Returns the <c>body</c> of the recorded <c>kv-main-get-{name}</c>.</summary>
    public static System.Text.Json.JsonElement GetBody(string name) =>
        FixtureJson.Root("kv-main-get-" + name).GetProperty("response").GetProperty("body");

    /// <summary>Returns the DER bytes of a recorded certificate.</summary>
    public static byte[] Cer(string name) => Convert.FromBase64String(GetBody(name).GetProperty("cer").GetString()!);

    /// <summary>Returns the version ID of a recorded certificate.</summary>
    public static string Version(string name) => LastSegment(GetBody(name).GetProperty("id").GetString()!);

    /// <summary>Returns the issuer name of the policy of a recorded certificate.</summary>
    public static string Issuer(string name) => GetBody(name).GetProperty("policy").GetProperty("issuer").GetProperty("name").GetString()!;

    /// <summary>Returns whether a recorded certificate is enabled.</summary>
    public static bool Enabled(string name) => GetBody(name).GetProperty("attributes").GetProperty("enabled").GetBoolean();

    /// <summary>Builds the vault the reader is asked to read, as the scanner would build it for <c>kv-qday-main</c>.</summary>
    public static VaultToRead MainVault(string? publicNetworkAccess = null) => new()
    {
        VaultUri = MainVaultUri,
        ScopeId = "/subscriptions/" + SubscriptionId,
        ArmId = MainArmId,
        TenantId = TenantId,
        Location = "westus",
        PublicNetworkAccess = publicNetworkAccess,
    };

    /// <summary>Returns whether the request is a GET of the certificate list of a vault.</summary>
    public static bool IsListOf(RecordedRequest request, string host) =>
        request.Method == "GET" && request.Url.IdnHost == host && request.Url.AbsolutePath == "/certificates";

    /// <summary>Returns whether the request is a GET of one certificate of the main vault.</summary>
    public static bool IsGetOf(RecordedRequest request, string name) =>
        request.Method == "GET" && request.Url.IdnHost == MainHost && request.Url.AbsolutePath == "/certificates/" + name;

    /// <summary>Returns a service error answer, as Key Vault sends it, with a message that holds what must never reach a result.</summary>
    public static HttpResponseMessage ServiceError(HttpStatusCode status, string code) => FixtureReplayHandler.JsonResponse(
        status,
        "{\"error\":{\"code\":\"" + code + "\",\"message\":\"secret-service-message caller oid=33333333-3333-3333-3333-333333333333 ip=203.0.113.10\"}}");

    /// <summary>Returns a certificate answer whose <c>cer</c> is the given bytes.</summary>
    public static HttpResponseMessage CertificateAnswer(string name, byte[] cer) => FixtureReplayHandler.JsonResponse(
        HttpStatusCode.OK,
        "{\"id\":\"https://kv-qday-main.vault.azure.net/certificates/" + name + "/00000000000000000000000000000009\",\"cer\":\"" + Convert.ToBase64String(cer) + "\",\"attributes\":{\"enabled\":true}}");

    [GeneratedRegex(@"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")]
    public static partial Regex Guid();

    [GeneratedRegex(@"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")]
    public static partial Regex IpAddress();

    private static string LastSegment(string text) => text[(text.LastIndexOf('/') + 1)..];
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>What the key list and the keys of the recorded vault <c>kv-qday-main</c> hold, read from the fixtures, and helpers that the key tests share.</summary>
internal static class KeyFixtures
{
    /// <summary>Returns the names of the keys the recorded list has, in its order: the keys of the twelve certificates (managed) and the seven standalone keys.</summary>
    public static IReadOnlyList<string> ListedNames() => [.. ListItems().Select(item => LastSegment(item.GetProperty("kid").GetString()!))];

    /// <summary>Returns the names of the standalone keys of <c>kv-qday-main</c>, in the order of the recorded list.</summary>
    public static IReadOnlyList<string> StandaloneNames() =>
        [.. ListItems().Where(item => !IsManaged(item)).Select(item => LastSegment(item.GetProperty("kid").GetString()!))];

    /// <summary>Returns the names of the keys that back a certificate, in the order of the recorded list.</summary>
    public static IReadOnlyList<string> ManagedNames() =>
        [.. ListItems().Where(IsManaged).Select(item => LastSegment(item.GetProperty("kid").GetString()!))];

    /// <summary>Returns the <c>body</c> of the recorded <c>kv-main-keys-get-{name}</c>.</summary>
    public static JsonElement GetBody(string name) => FixtureJson.Root("kv-main-keys-get-" + name).GetProperty("response").GetProperty("body");

    /// <summary>Returns the <c>key_ops</c> of a recorded key.</summary>
    public static IReadOnlyList<string> Operations(string name) =>
        [.. GetBody(name).GetProperty("key").GetProperty("key_ops").EnumerateArray().Select(item => item.GetString()!)];

    /// <summary>Returns the version ID of a recorded key.</summary>
    public static string Version(string name) => LastSegment(GetBody(name).GetProperty("key").GetProperty("kid").GetString()!);

    /// <summary>Returns whether a recorded key is enabled.</summary>
    public static bool Enabled(string name) => GetBody(name).GetProperty("attributes").GetProperty("enabled").GetBoolean();

    /// <summary>
    /// Returns a time attribute of a recorded key (<c>created</c> or <c>updated</c>, seconds since 1970) in the form the key assets use, or <see langword="null"/> when the key has none.
    /// </summary>
    public static string? Time(string name, string attribute) =>
        GetBody(name).GetProperty("attributes").TryGetProperty(attribute, out var seconds)
            ? DateTimeOffset.FromUnixTimeSeconds(seconds.GetInt64()).UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture)
            : null;

    /// <summary>Returns whether the request is a GET of the key list of a vault, in either form: <c>/keys/</c> as the SDK sends it first, and <c>/keys</c> as a paging link says it.</summary>
    public static bool IsListOf(RecordedRequest request, string host) =>
        request.Method == "GET" && request.Url.IdnHost == host && request.Url.AbsolutePath is "/keys" or "/keys/";

    /// <summary>Returns whether the request is a GET of one key of the main vault, as the SDK sends it: <c>/keys/{name}/</c>.</summary>
    public static bool IsGetOf(RecordedRequest request, string name) =>
        request.Method == "GET" && request.Url.IdnHost == CertificateFixtures.MainHost && request.Url.AbsolutePath == "/keys/" + name + "/";

    /// <summary>Returns whether the request is any request to the key routes of a vault: the key list or one key.</summary>
    public static bool IsKeyRequest(RecordedRequest request) =>
        request.Url.IdnHost.EndsWith(".vault.azure.net", StringComparison.Ordinal) && request.Url.AbsolutePath.StartsWith("/keys", StringComparison.Ordinal);

    /// <summary>Returns a key answer for the main vault: <c>key_ops</c>, <c>kty</c> and the given parameters of the public part.</summary>
    /// <param name="name">The name of the key.</param>
    /// <param name="publicPart">The JSON members of the key besides <c>kid</c>, for example <c>"kty":"RSA","key_ops":["sign"],"n":"AQAB","e":"AQAB"</c>.</param>
    /// <param name="attributes">The JSON members of the attributes.</param>
    public static HttpResponseMessage KeyAnswer(string name, string publicPart, string attributes = "\"enabled\":true") => FixtureReplayHandler.JsonResponse(
        System.Net.HttpStatusCode.OK,
        "{\"key\":{\"kid\":\"https://kv-qday-main.vault.azure.net/keys/" + name + "/00000000000000000000000000000009\"," + publicPart + "},\"attributes\":{" + attributes + "}}");

    private static JsonElement[] ListItems() =>
        [.. FixtureJson.Root("kv-main-keys-list").GetProperty("response").GetProperty("body").GetProperty("value").EnumerateArray()];

    private static bool IsManaged(JsonElement item) => item.TryGetProperty("managed", out var managed) && managed.GetBoolean();

    private static string LastSegment(string text) => text[(text.LastIndexOf('/') + 1)..];
}

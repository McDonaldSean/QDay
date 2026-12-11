// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;

namespace QDay.Azure.Tests;

/// <summary>A request the <see cref="FixtureReplayHandler"/> saw.</summary>
/// <param name="Method">The HTTP method.</param>
/// <param name="Url">The full URL as sent.</param>
/// <param name="Authenticated">Whether the request carried an <c>Authorization</c> header.</param>
/// <param name="Body">The request body as text, or <see langword="null"/> when there was none.</param>
/// <param name="Fixture">The name of the fixture whose response was served, or <see langword="null"/> for an override and for a request that matched nothing.</param>
internal sealed record RecordedRequest(string Method, Uri Url, bool Authenticated, string? Body, string? Fixture);

/// <summary>Thrown when a request matches no fixture, no alias and no override.</summary>
internal sealed class FixtureNotFoundException : Exception
{
    public FixtureNotFoundException(string message)
        : base(message)
    {
    }
}

/// <summary>
/// Answers every request from the recorded fixtures under tests/fixtures/azure, and never touches the network.
/// Matching is stateless, so the handler is safe for concurrent requests. A request matches a fixture when the method is equal, the URL is equal after
/// normalization (scheme and host in lower case, default port removed, path exact, query compared as a set of decoded pairs), and the fixture's
/// <c>authenticated</c> flag equals whether the request has an <c>Authorization</c> header. Resource Graph POSTs also compare the JSON body.
/// The order is: the challenge rule (a request without <c>Authorization</c> to a vault that has a <c>*-challenge</c> fixture gets that fixture),
/// then overrides, then aliases, then the fixtures. A fixture that records a failure (no HTTP response, such as a name that does not resolve)
/// matches whether or not the request is authenticated, because name resolution fails before any token is involved; and because such a failure belongs to the host,
/// a request to that host that matches no other fixture (for example the key list of a vault whose certificate list was recorded) gets the same failure.
/// <para>
/// A vault has one challenge fixture for each kind of request: the challenge of the certificates (<c>/certificates</c>) and of the keys (<c>/keys</c>). The challenge rule picks the one of the first path segment of the request
/// and falls back to the certificate one. The Key Vault key client asks for the key list as <c>/keys/</c> and for one key as <c>/keys/{name}/</c> (with a trailing slash), where the fixtures were recorded without it: a trailing slash on a path under
/// <c>/keys</c> is not part of the match.
/// </para>
/// </summary>
/// <remarks>
/// The Key Vault client sends its first request to a vault without <c>Authorization</c>, and it remembers the challenge it gets for the rest of
/// the process. So a test sees that first request only when no earlier test has used the same vault. A test must give the same result either
/// way: count requests that are <see cref="RecordedRequest.Authenticated"/> when the number matters, and look at all requests when the point is
/// that something was never sent.
/// </remarks>
internal sealed class FixtureReplayHandler : HttpMessageHandler
{
    private const string ChallengeSuffix = "-challenge";
    private const string CertificatesSegment = "certificates";

    private readonly Fixture[] _fixtures;
    private readonly Dictionary<string, Fixture> _byName;
    private readonly Dictionary<(string Host, string Kind), Fixture> _challenges;
    private readonly Dictionary<string, Fixture> _failureByHost;
    private readonly object _gate = new();
    private readonly List<(Fixture Request, Fixture Response)> _aliases = [];
    private readonly List<(Func<RecordedRequest, bool> Match, Func<RecordedRequest, CancellationToken, Task<HttpResponseMessage>> Respond)> _overrides = [];
    private readonly ConcurrentQueue<RecordedRequest> _requests = new();
    private readonly ConcurrentQueue<RecordedRequest> _unmatched = new();

    public FixtureReplayHandler()
    {
        _fixtures = [.. AzureFixtures.All().Select(f => Fixture.Parse(f.Name, f.Text))];
        _byName = _fixtures.ToDictionary(f => f.Name, StringComparer.Ordinal);
        _challenges = _fixtures
            .Where(f => f.Name.EndsWith(ChallengeSuffix, StringComparison.Ordinal) && !f.Authenticated && f.Status is not null)
            .ToDictionary(f => (f.Url.IdnHost.ToLowerInvariant(), FirstSegment(f.Url)));
        _failureByHost = _fixtures
            .Where(f => f.Failure is not null)
            .GroupBy(f => f.Url.IdnHost, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>Gets every request seen, in the order they arrived.</summary>
    public IReadOnlyList<RecordedRequest> Requests => [.. _requests];

    /// <summary>Gets the requests that matched nothing.</summary>
    public IReadOnlyList<RecordedRequest> Unmatched => [.. _unmatched];

    /// <summary>Serves the recorded response of one fixture for the recorded request of another.</summary>
    /// <param name="requestOfFixture">The name of the fixture whose request is to be matched.</param>
    /// <param name="responseOfFixture">The name of the fixture whose response is to be served.</param>
    public void Alias(string requestOfFixture, string responseOfFixture)
    {
        var request = Find(requestOfFixture);
        var response = Find(responseOfFixture);
        lock (_gate)
        {
            _aliases.Add((request, response));
        }
    }

    /// <summary>
    /// Answers requests that match with a synthetic response, for cases that were not recorded. Overrides are checked before the aliases and the
    /// fixtures; the first one that matches wins. An override never sees a request without <c>Authorization</c> to a vault that has a
    /// <c>*-challenge</c> fixture: that request always gets the recorded challenge. For any other host an override sees every request.
    /// </summary>
    /// <param name="match">Decides whether the override answers the request.</param>
    /// <param name="respond">Builds the response. It may throw, for example an <see cref="HttpRequestException"/>.</param>
    public void Override(Func<RecordedRequest, bool> match, Func<RecordedRequest, HttpResponseMessage> respond)
    {
        ArgumentNullException.ThrowIfNull(match);
        ArgumentNullException.ThrowIfNull(respond);
        OverrideAsync(match, (request, _) => Task.FromResult(respond(request)));
    }

    /// <summary>
    /// Like <see cref="Override(Func{RecordedRequest, bool}, Func{RecordedRequest, HttpResponseMessage})"/>, but the answer is built asynchronously and gets the cancellation token of the request, so that
    /// a test can hold a request in flight without blocking a thread and see whether the token was cancelled. The same rules hold: overrides are checked before the aliases and the fixtures, and the first one that matches wins.
    /// </summary>
    /// <param name="match">Decides whether the override answers the request.</param>
    /// <param name="respond">Builds the response. It may throw, and it may end with a cancellation.</param>
    public void OverrideAsync(Func<RecordedRequest, bool> match, Func<RecordedRequest, CancellationToken, Task<HttpResponseMessage>> respond)
    {
        ArgumentNullException.ThrowIfNull(match);
        ArgumentNullException.ThrowIfNull(respond);
        lock (_gate)
        {
            _overrides.Add((match, respond));
        }
    }

    /// <summary>Builds a synthetic JSON response.</summary>
    /// <param name="status">The status code.</param>
    /// <param name="json">The body.</param>
    /// <returns>The response.</returns>
    public static HttpResponseMessage JsonResponse(HttpStatusCode status, string json)
    {
        var response = new HttpResponseMessage(status)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };
        return response;
    }

    // The Azure SDK's synchronous pipeline calls Send. Replaying a fixture does no I/O, so waiting here cannot deadlock.
    protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken) =>
        SendAsync(request, cancellationToken).GetAwaiter().GetResult();

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        var url = request.RequestUri ?? throw new InvalidOperationException("The request has no URI.");
        var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        var seen = new RecordedRequest(request.Method.Method, url, request.Headers.Authorization is not null || request.Headers.Contains("Authorization"), body, null);

        (Func<RecordedRequest, bool> Match, Func<RecordedRequest, CancellationToken, Task<HttpResponseMessage>> Respond)[] overrides;
        (Fixture Request, Fixture Response)[] aliases;
        lock (_gate)
        {
            overrides = [.. _overrides];
            aliases = [.. _aliases];
        }

        // The challenge comes first. The Key Vault client sends its first request to a vault without Authorization and remembers the
        // challenge for the rest of the process, so whether a test sees that request depends on the tests that ran before it. An override
        // that answered it would make the test depend on that order.
        if (!seen.Authenticated && FindChallenge(url) is { } challenge)
        {
            return Serve(challenge, seen, request);
        }

        foreach (var (match, respond) in overrides)
        {
            if (match(seen))
            {
                _requests.Enqueue(seen);
                return Attach(await respond(seen, cancellationToken).ConfigureAwait(false), request);
            }
        }

        foreach (var (aliased, response) in aliases)
        {
            if (Matches(aliased, seen))
            {
                return Serve(response, seen, request);
            }
        }

        var fixture = _fixtures.FirstOrDefault(f => Matches(f, seen));
        if (fixture is not null)
        {
            return Serve(fixture, seen, request);
        }

        if (_failureByHost.TryGetValue(url.IdnHost, out var failure))
        {
            return Serve(failure, seen, request);
        }

        _requests.Enqueue(seen);
        _unmatched.Enqueue(seen);
        throw new FixtureNotFoundException(
            $"No fixture matches {seen.Method} {seen.Url} (authenticated: {seen.Authenticated}). Record the sandbox again with eng/sandbox/Save-QDaySandboxResponses.ps1 and sanitize it with eng/sandbox/ConvertTo-QDayFixtures.ps1.");
    }

    // The challenge of a vault for the kind of request (keys or certificates); the certificate one when the vault has none for the kind.
    private Fixture? FindChallenge(Uri url)
    {
        var host = url.IdnHost.ToLowerInvariant();
        return _challenges.TryGetValue((host, FirstSegment(url)), out var challenge) ? challenge
            : _challenges.TryGetValue((host, CertificatesSegment), out var fallback) ? fallback
            : null;
    }

    private static string FirstSegment(Uri uri)
    {
        var path = uri.AbsolutePath.TrimStart('/');
        var slash = path.IndexOf('/', StringComparison.Ordinal);
        return (slash < 0 ? path : path[..slash]).ToLowerInvariant();
    }

    private static HttpResponseMessage Attach(HttpResponseMessage response, HttpRequestMessage request)
    {
        response.RequestMessage = request;
        return response;
    }

    private HttpResponseMessage Serve(Fixture fixture, RecordedRequest seen, HttpRequestMessage request)
    {
        _requests.Enqueue(seen with { Fixture = fixture.Name });

        if (fixture.Failure is not null)
        {
            throw new HttpRequestException(
                Enum.Parse<HttpRequestError>(fixture.Failure),
                "The fixture " + fixture.Name + " records a request that got no HTTP response.");
        }

        var response = new HttpResponseMessage((HttpStatusCode)fixture.Status!.Value)
        {
            RequestMessage = request,
        };

        var content = new StringContent(fixture.BodyText ?? string.Empty, Encoding.UTF8);
        content.Headers.Remove("Content-Type");
        response.Content = content;
        foreach (var (name, value) in fixture.Headers)
        {
            if (string.Equals(name, "Content-Type", StringComparison.OrdinalIgnoreCase))
            {
                content.Headers.TryAddWithoutValidation(name, value);
            }
            else
            {
                response.Headers.TryAddWithoutValidation(name, value);
            }
        }

        return response;
    }

    private Fixture Find(string name) =>
        _byName.TryGetValue(name, out var fixture) ? fixture : throw new ArgumentException($"There is no fixture named {name}.", nameof(name));

    private static bool Matches(Fixture fixture, RecordedRequest seen)
    {
        if (!string.Equals(fixture.Method, seen.Method, StringComparison.Ordinal)
            || !string.Equals(fixture.NormalizedUrl, Normalize(seen.Url), StringComparison.Ordinal))
        {
            return false;
        }

        if (fixture.Failure is null && fixture.Authenticated != seen.Authenticated)
        {
            return false;
        }

        return fixture.RequestBody is null || BodyMatches(fixture.RequestBody.Value, seen.Body);
    }

    internal static string Normalize(Uri uri)
    {
        var builder = new StringBuilder();
        builder.Append(uri.Scheme.ToLowerInvariant()).Append("://").Append(uri.IdnHost.ToLowerInvariant());
        if (!uri.IsDefaultPort)
        {
            builder.Append(':').Append(uri.Port.ToString(CultureInfo.InvariantCulture));
        }

        // The SDK asks for a key list as /keys/ and for a key as /keys/{name}/; the fixtures were recorded without the trailing slash.
        var path = uri.AbsolutePath;
        if (path.StartsWith("/keys/", StringComparison.Ordinal) && path.EndsWith('/'))
        {
            path = path[..^1];
        }

        builder.Append(path).Append('?');

        var pairs = new List<string>();
        var query = uri.Query.TrimStart('?');
        if (query.Length > 0)
        {
            foreach (var part in query.Split('&'))
            {
                var equals = part.IndexOf('=', StringComparison.Ordinal);
                var name = equals < 0 ? part : part[..equals];
                var value = equals < 0 ? string.Empty : part[(equals + 1)..];
                pairs.Add(Uri.UnescapeDataString(name) + "=" + Uri.UnescapeDataString(value));
            }
        }

        pairs.Sort(StringComparer.Ordinal);
        builder.AppendJoin('&', pairs);
        return builder.ToString();
    }

    // query exact; subscriptions and managementGroups as sets ignoring case; options.$top and options.$skipToken equal or both absent; options.resultFormat equal.
    private static bool BodyMatches(JsonElement expected, string? actualText)
    {
        if (string.IsNullOrWhiteSpace(actualText))
        {
            return false;
        }

        try
        {
            using var actualDocument = JsonDocument.Parse(actualText);
            var actual = actualDocument.RootElement;
            return actual.ValueKind == JsonValueKind.Object
                && Text(expected, "query") == Text(actual, "query")
                && Set(expected, "subscriptions").SetEquals(Set(actual, "subscriptions"))
                && Set(expected, "managementGroups").SetEquals(Set(actual, "managementGroups"))
                && Option(expected, "$top") == Option(actual, "$top")
                && Option(expected, "$skipToken") == Option(actual, "$skipToken")
                && Option(expected, "resultFormat") == Option(actual, "resultFormat");
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static string? Text(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static HashSet<string> Set(JsonElement element, string name)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (element.TryGetProperty(name, out var array) && array.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in array.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String)
                {
                    set.Add(item.GetString()!);
                }
            }
        }

        return set;
    }

    private static string? Option(JsonElement element, string name) =>
        element.TryGetProperty("options", out var options)
        && options.ValueKind == JsonValueKind.Object
        && options.TryGetProperty(name, out var value)
        && value.ValueKind != JsonValueKind.Null
            ? value.ValueKind == JsonValueKind.String ? value.GetString() : value.GetRawText()
            : null;

    private sealed class Fixture
    {
        private Fixture(string name, string method, Uri url, bool authenticated, JsonElement? requestBody, int? status, string? bodyText, IReadOnlyList<(string Name, string Value)> headers, string? failure)
        {
            Name = name;
            Method = method;
            Url = url;
            NormalizedUrl = Normalize(url);
            Authenticated = authenticated;
            RequestBody = requestBody;
            Status = status;
            BodyText = bodyText;
            Headers = headers;
            Failure = failure;
        }

        public string Name { get; }

        public string Method { get; }

        public Uri Url { get; }

        public string NormalizedUrl { get; }

        public bool Authenticated { get; }

        public JsonElement? RequestBody { get; }

        public int? Status { get; }

        public string? BodyText { get; }

        public IReadOnlyList<(string Name, string Value)> Headers { get; }

        public string? Failure { get; }

        public static Fixture Parse(string name, string text)
        {
            using var document = JsonDocument.Parse(text);
            var root = document.RootElement;
            var request = root.GetProperty("request");
            var requestBody = request.TryGetProperty("body", out var body) && body.ValueKind == JsonValueKind.Object && request.GetProperty("method").GetString() == "POST"
                ? body.Clone()
                : (JsonElement?)null;

            var url = new Uri(request.GetProperty("url").GetString()!);
            var method = request.GetProperty("method").GetString()!;
            var authenticated = request.GetProperty("authenticated").GetBoolean();

            if (root.TryGetProperty("failure", out var failure))
            {
                return new Fixture(name, method, url, authenticated, requestBody, null, null, [], failure.GetString());
            }

            var response = root.GetProperty("response");
            var headers = new List<(string, string)>();
            if (response.TryGetProperty("headers", out var headerObject))
            {
                headers.AddRange(headerObject.EnumerateObject().Select(h => (h.Name, h.Value.GetString()!)));
            }

            string? bodyText = null;
            if (response.TryGetProperty("body", out var responseBody))
            {
                bodyText = responseBody.GetRawText();
            }
            else if (response.TryGetProperty("bodyText", out var responseText))
            {
                bodyText = responseText.GetString();
            }

            return new Fixture(name, method, url, authenticated, requestBody, response.GetProperty("status").GetInt32(), bodyText, headers, null);
        }
    }
}

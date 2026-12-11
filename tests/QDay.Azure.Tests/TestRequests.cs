// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;

using Azure.Core;
using Azure.Core.Pipeline;

namespace QDay.Azure.Tests;

/// <summary>Builds SDK requests for tests, and reads the request of a fixture. Nothing here sends anything.</summary>
internal static class TestRequests
{
    // The handler throws: a request that is built here and sent by mistake can never reach a network.
    private static readonly HttpClientTransport Factory = new(new NeverHandler());

    /// <summary>Builds a request with the given method and URL and, optionally, headers.</summary>
    /// <param name="method">The method.</param>
    /// <param name="url">The URL.</param>
    /// <param name="headerNames">Names of headers to add; every header gets the value <c>test-header-value</c>.</param>
    /// <returns>The request.</returns>
    public static Request Create(string method, string url, params string[] headerNames)
    {
        var request = Factory.CreateRequest();
        request.Method = new RequestMethod(method);
        request.Uri.Reset(new Uri(url));
        foreach (var name in headerNames)
        {
            request.Headers.Add(name, "test-header-value");
        }

        return request;
    }

    /// <summary>Reads the method and URL a fixture recorded, in the form that the SDK sends (see <see cref="AsSent(string)"/>).</summary>
    /// <param name="fixtureName">The fixture name.</param>
    /// <returns>The method and the URL.</returns>
    public static (string Method, string Url) OfFixture(string fixtureName)
    {
        var text = AzureFixtures.All().Single(f => f.Name == fixtureName).Text;
        using var document = JsonDocument.Parse(text);
        var request = document.RootElement.GetProperty("request");
        return (request.GetProperty("method").GetString()!, AsSent(request.GetProperty("url").GetString()!));
    }

    /// <summary>
    /// Returns the URL in the form that the SDK sends. The key client asks for one key as <c>/keys/{name}/</c>, with a trailing slash (an empty version), where the fixtures were recorded as
    /// <c>/keys/{name}</c>; every other URL is returned as it is. The list of keys needs no change: the guard allows <c>/keys</c>, which is what a paging link says, and <c>/keys/</c>, which the first request says.
    /// </summary>
    /// <param name="url">The URL of a fixture.</param>
    /// <returns>The URL as the SDK sends it.</returns>
    public static string AsSent(string url)
    {
        var uri = new Uri(url);
        var path = uri.AbsolutePath;
        var query = url.IndexOf('?', StringComparison.Ordinal);
        return path.StartsWith("/keys/", StringComparison.Ordinal) && !path.EndsWith('/') && query > 0 ? url.Insert(query, "/") : url;
    }

    private sealed class NeverHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("A request that was only built for a test was sent.");
    }
}

/// <summary>Client options for a plain pipeline that tests build around a transport.</summary>
internal sealed class PlainClientOptions : ClientOptions
{
}

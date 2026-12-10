// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;

using Azure.Core;

namespace QDay.Azure.Tests;

/// <summary>A credential that returns the same fake token for every request and remembers what it was asked for.</summary>
internal sealed class FakeCredential : TokenCredential
{
    private readonly ConcurrentQueue<TokenRequestContext> _requests = new();

    /// <summary>Gets every token request, in the order they arrived.</summary>
    public IReadOnlyList<TokenRequestContext> Requests => [.. _requests];

    /// <summary>Gets the distinct scopes that were asked for, sorted.</summary>
    public IReadOnlyList<string> Scopes => [.. _requests.SelectMany(r => r.Scopes).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)];

    public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) => Issue(requestContext);

    public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
        new(Issue(requestContext));

    private AccessToken Issue(TokenRequestContext requestContext)
    {
        _requests.Enqueue(requestContext);
        return new AccessToken("fake-token-for-tests", DateTimeOffset.UtcNow.AddHours(1));
    }
}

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
        // The Azure SDK compares the expiry of a token with the clock of the machine, not with a clock a test can set, so the token is timed by the clock of the machine.
        return new AccessToken("fake-token-for-tests", TimeProvider.System.GetUtcNow().AddHours(1));
    }
}

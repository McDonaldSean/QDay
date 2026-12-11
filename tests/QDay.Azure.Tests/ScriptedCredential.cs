// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;

using Azure.Core;

namespace QDay.Azure.Tests;

/// <summary>
/// A credential for the tests of the token cache. A test decides what the n-th request returns or throws. When it is gated, an asynchronous request that has no claims
/// does not end before the test calls <see cref="Release"/>: that keeps a request in flight without a clock. The synchronous method never waits.
/// </summary>
internal sealed class ScriptedCredential : TokenCredential
{
    private readonly Func<int, TokenRequestContext, AccessToken> _issue;
    private readonly TaskCompletionSource? _gate;
    private readonly TaskCompletionSource _firstAsyncCall = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly ConcurrentQueue<TokenRequestContext> _requests = new();
    private readonly ConcurrentQueue<bool> _cancellable = new();
    private int _calls;

    /// <summary>Initializes a new instance of the <see cref="ScriptedCredential"/> class.</summary>
    /// <param name="issue">Gives the answer of the n-th request (counted from 1) or throws.</param>
    /// <param name="gated">Whether an asynchronous request without claims waits for <see cref="Release"/>.</param>
    public ScriptedCredential(Func<int, TokenRequestContext, AccessToken> issue, bool gated = false)
    {
        _issue = issue;
        _gate = gated ? new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously) : null;
    }

    /// <summary>Gets how often the credential was asked, by either method.</summary>
    public int Calls => Volatile.Read(ref _calls);

    /// <summary>Gets every request, in the order they arrived.</summary>
    public IReadOnlyList<TokenRequestContext> Requests => [.. _requests];

    /// <summary>Gets, for every request, whether the cancellation token it was given could be cancelled.</summary>
    public IReadOnlyList<bool> CancellableTokens => [.. _cancellable];

    /// <summary>Gets a task that ends when the first asynchronous request has arrived (and, when gated, is waiting).</summary>
    public Task FirstAsyncCall => _firstAsyncCall.Task;

    /// <summary>Lets the gated asynchronous requests end.</summary>
    public void Release() => _gate?.TrySetResult();

    public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken)
    {
        var number = Enter(requestContext, cancellationToken);
        return _issue(number, requestContext);
    }

    public override async ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken)
    {
        var number = Enter(requestContext, cancellationToken);
        _firstAsyncCall.TrySetResult();
        if (_gate is not null && string.IsNullOrEmpty(requestContext.Claims))
        {
            // The wait is a net that turns a hang into a failure. It is never what puts events in order.
            await _gate.Task.WaitAsync(TimeSpan.FromSeconds(30), CancellationToken.None).ConfigureAwait(false);
        }

        return _issue(number, requestContext);
    }

    private int Enter(TokenRequestContext requestContext, CancellationToken cancellationToken)
    {
        var number = Interlocked.Increment(ref _calls);
        _requests.Enqueue(requestContext);
        _cancellable.Enqueue(cancellationToken.CanBeCanceled);
        return number;
    }
}

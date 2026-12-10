// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Core;

namespace QDay.Azure.Tests;

/// <summary>A credential whose token requests all throw the given exception, and that counts how often it was asked.</summary>
internal sealed class ThrowingCredential : TokenCredential
{
    private readonly Exception _exception;
    private readonly bool _throwSynchronously;
    private int _calls;

    /// <summary>Initializes a new instance of the <see cref="ThrowingCredential"/> class.</summary>
    /// <param name="exception">What every token request throws.</param>
    /// <param name="throwSynchronously">When <see langword="true"/> the asynchronous method throws when it is called; otherwise it returns a task that is faulted.</param>
    public ThrowingCredential(Exception exception, bool throwSynchronously = true)
    {
        _exception = exception;
        _throwSynchronously = throwSynchronously;
    }

    /// <summary>Gets how often the credential was asked.</summary>
    public int Calls => Volatile.Read(ref _calls);

    public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _calls);
        throw _exception;
    }

    public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _calls);
        return _throwSynchronously ? throw _exception : ValueTask.FromException<AccessToken>(_exception);
    }
}

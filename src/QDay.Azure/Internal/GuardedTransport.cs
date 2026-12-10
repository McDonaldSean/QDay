// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Core;
using Azure.Core.Pipeline;

namespace QDay.Azure.Internal;

/// <summary>
/// A transport that hands a request to the transport it wraps only after <see cref="ReadOnlyGuard"/> has allowed it. It sits below every
/// pipeline policy, so nothing above it can change a request after the check. It never disposes the transport it wraps.
/// </summary>
internal sealed class GuardedTransport : HttpPipelineTransport
{
    private readonly HttpPipelineTransport _inner;
    private readonly ReadOnlyGuard _guard;

    /// <summary>Initializes a new instance of the <see cref="GuardedTransport"/> class.</summary>
    /// <param name="inner">The transport that sends the requests the guard allows.</param>
    /// <param name="guard">The guard that checks every request.</param>
    public GuardedTransport(HttpPipelineTransport inner, ReadOnlyGuard guard)
    {
        ArgumentNullException.ThrowIfNull(inner);
        ArgumentNullException.ThrowIfNull(guard);

        _inner = inner;
        _guard = guard;
    }

    /// <inheritdoc/>
    public override Request CreateRequest() => _inner.CreateRequest();

    /// <inheritdoc/>
    public override void Process(HttpMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);

        _guard.Check(message.Request);
        _inner.Process(message);
    }

    /// <inheritdoc/>
    public override ValueTask ProcessAsync(HttpMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);

        _guard.Check(message.Request);
        return _inner.ProcessAsync(message);
    }

    /// <inheritdoc/>
    public override void Update(HttpPipelineTransportOptions options) => _inner.Update(options);
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Core;
using Azure.Core.Pipeline;

namespace QDay.Azure.Internal;

/// <summary>
/// A transport that hands a request to the transport it wraps only after <see cref="ReadOnlyGuard"/> has allowed it. It sits below every
/// pipeline policy, so nothing above it can change a request after the check. It never disposes the transport it wraps, and it does not let
/// the transport be told to follow redirects (see <see cref="Update(HttpPipelineTransportOptions)"/>).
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

    /// <summary>
    /// Passes the transport options on to the transport this one wraps, unless they ask the transport to follow redirects by itself. A redirect that
    /// the inner transport follows happens below the guard and is never checked, so that request is refused here, before the inner transport has seen it.
    /// </summary>
    /// <param name="options">The transport options the pipeline asks to apply.</param>
    /// <exception cref="ReadOnlyGuardException"><see cref="HttpPipelineTransportOptions.IsClientRedirectEnabled"/> is <see langword="true"/>.</exception>
    public override void Update(HttpPipelineTransportOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (options.IsClientRedirectEnabled)
        {
            throw new ReadOnlyGuardException(
                "The read-only guard refused to enable redirects on the transport: a redirect that the transport follows by itself is not checked by the guard.");
        }

        _inner.Update(options);
    }
}

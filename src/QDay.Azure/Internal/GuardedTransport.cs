// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Core;
using Azure.Core.Pipeline;

namespace QDay.Azure.Internal;

/// <summary>
/// A transport that hands a request to the transport it wraps only after <see cref="ReadOnlyGuard"/> has allowed it. It is installed last, below every
/// pipeline policy, so the request that is checked is the one that this transport hands on. It never disposes the transport it wraps, and it does not let
/// the transport be told to follow redirects (see <see cref="Update(HttpPipelineTransportOptions)"/>). It fails closed: when the check of a request
/// throws anything but a <see cref="ReadOnlyGuardException"/>, the request is refused with a <see cref="ReadOnlyGuardException"/> and is not handed on.
/// A failure of the wrapped transport itself (a network failure, for example) is not touched: it comes out as it went in.
/// <para>
/// What that protects against: QDay's own mistakes, behaviour of the SDK clients that nobody expected, and answers of a hostile or broken service. It is not a
/// sandbox for the host's own code. The transport that is wrapped, an <c>HttpClient</c> or a transport that the host supplied, and every policy the host added
/// run with the trust of the host, which holds the credential anyway: a host policy that keeps a request and changes it while it is being sent, after the
/// check, is not stopped, and neither is a host transport that follows a redirect by itself (the host is told to turn that off; see <c>AzureScanOptions.HttpClient</c>).
/// </para>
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

        CheckRequest(message);
        _inner.Process(message);
    }

    /// <inheritdoc/>
    public override ValueTask ProcessAsync(HttpMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);

        CheckRequest(message);
        return _inner.ProcessAsync(message);
    }

    // The net goes around the call of the guard only, never around the call of the inner transport: a failure of the network must come out unchanged.
    // Anything the check throws that is not a refusal means that the request was not examined. It is then refused (and not handed on), and it is
    // said as a refusal, so that it stops the scan and cannot be taken for an answer that could not be read.
    private void CheckRequest(HttpMessage message)
    {
        try
        {
            _guard.Check(message.Request);
        }
        catch (Exception ex) when (ex is not ReadOnlyGuardException)
        {
            // The inner exception is left out on purpose: its message can carry the URI.
            throw new ReadOnlyGuardException("The read-only guard could not examine a request, so the request was refused.");
        }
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

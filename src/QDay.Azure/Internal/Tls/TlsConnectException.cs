// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

namespace QDay.Azure.Internal.Tls;

/// <summary>Thrown by a connector when no connection could be made. It says only which kind of failure it was: no message of the system is kept.</summary>
internal sealed class TlsConnectException : Exception
{
    /// <summary>Initializes a new instance of the <see cref="TlsConnectException"/> class.</summary>
    /// <param name="kind">The kind of failure: one of <see cref="TlsProbeResult.IsConnectionFailure"/>.</param>
    public TlsConnectException(TlsProbeKind kind)
        : base("The connection could not be made.") => Kind = kind;

    /// <summary>Gets the kind of failure.</summary>
    public TlsProbeKind Kind { get; }
}

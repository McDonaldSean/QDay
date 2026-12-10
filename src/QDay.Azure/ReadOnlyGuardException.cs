// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Scanning;

namespace QDay.Azure;

/// <summary>
/// Thrown when a request that QDay was about to send is not on the read-only allowlist. The request is never sent.
/// This is a <see cref="ScanIntegrityException"/>, so the scan engine stops the whole scan instead of recording a skipped resource.
/// The message names the method, scheme, host and path and the rule that failed. It never contains the query string or a header value.
/// </summary>
public sealed class ReadOnlyGuardException : ScanIntegrityException
{
    /// <summary>Initializes a new instance of the <see cref="ReadOnlyGuardException"/> class.</summary>
    public ReadOnlyGuardException()
    {
    }

    /// <summary>Initializes a new instance of the <see cref="ReadOnlyGuardException"/> class.</summary>
    /// <param name="message">The error message.</param>
    public ReadOnlyGuardException(string? message)
        : base(message)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="ReadOnlyGuardException"/> class.</summary>
    /// <param name="message">The error message.</param>
    /// <param name="innerException">The exception that caused this one.</param>
    public ReadOnlyGuardException(string? message, Exception? innerException)
        : base(message, innerException)
    {
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Scanning;

namespace QDay.Azure;

/// <summary>
/// Thrown when a request that QDay was about to send is not on the read-only allowlist or could not be examined (a request that cannot be examined is refused
/// and never sent), or when a client asks the credential for a token for another service than its own. The request is never sent and the credential is never asked.
/// This is a <see cref="ScanIntegrityException"/>, so the scan engine stops the whole scan instead of recording a skipped resource.
/// The message of a refused request names the method, scheme and host and, for an <c>https</c> URI, the path, and the rule that failed; the message of a refused token
/// request names the client. Neither contains the query string, a header value or a scope.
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

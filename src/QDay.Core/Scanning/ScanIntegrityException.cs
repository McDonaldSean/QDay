// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Core.Scanning;

/// <summary>Thrown to abort a whole scan, for example when a read-only guard is violated. The engine never swallows it.</summary>
public class ScanIntegrityException : Exception
{
    /// <summary>Initializes a new instance of the <see cref="ScanIntegrityException"/> class.</summary>
    public ScanIntegrityException()
    {
    }

    /// <summary>Initializes a new instance of the <see cref="ScanIntegrityException"/> class.</summary>
    /// <param name="message">The error message.</param>
    public ScanIntegrityException(string? message)
        : base(message)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="ScanIntegrityException"/> class.</summary>
    /// <param name="message">The error message.</param>
    /// <param name="innerException">The exception that caused this one.</param>
    public ScanIntegrityException(string? message, Exception? innerException)
        : base(message, innerException)
    {
    }
}

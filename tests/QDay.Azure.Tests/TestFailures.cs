// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Azure.Tests;

/// <summary>Exceptions that the runtime throws and that code analysis does not let a test construct.</summary>
internal static class TestFailures
{
    /// <summary>Returns a real <see cref="NullReferenceException"/>, thrown by dereferencing null: the kind of exception that a bug in QDay's own code throws.</summary>
    /// <returns>The exception.</returns>
    public static NullReferenceException NullReference()
    {
        string? text = null;
        var exception = Record.Exception(() => text!.GetHashCode());
        return Assert.IsType<NullReferenceException>(exception);
    }
}

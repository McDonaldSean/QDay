// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Cli;

/// <summary>
/// Writes whole lines to a writer from several threads without mixing them. There is one for the standard error of an invocation: a second one over the same
/// writer would have a lock of its own, and the two would not keep each other's lines apart.
/// </summary>
internal sealed class LineWriter(TextWriter writer)
{
    private readonly Lock _lock = new();

    /// <summary>Writes one line.</summary>
    /// <param name="line">The text of the line, without a line end.</param>
    public void WriteLine(string line)
    {
        lock (_lock)
        {
            writer.WriteLine(line);
        }
    }
}

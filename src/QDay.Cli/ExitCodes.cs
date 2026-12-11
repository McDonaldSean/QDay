// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Cli;

/// <summary>The exit codes of the tool. They are part of its contract: scripts and pipelines depend on them.</summary>
internal static class ExitCodes
{
    /// <summary>The scan read everything it found and no finding reached the <c>--fail-on</c> priority. Also <c>permissions</c>, <c>--help</c> and <c>--version</c>.</summary>
    public const int Success = 0;

    /// <summary>At least one finding has the <c>--fail-on</c> priority or a higher one, whether or not the scan was complete.</summary>
    public const int FindingsAtThreshold = 1;

    /// <summary>The scan was incomplete and exit code 1 does not apply.</summary>
    public const int IncompleteScan = 2;

    /// <summary>The command could not run or was stopped: an invalid command line, invalid settings, a report file that could not be written, the read-only guard or an unexpected error.</summary>
    public const int Failed = 3;

    /// <summary>The scan was cancelled, for example with Ctrl+C.</summary>
    public const int Cancelled = 130;
}

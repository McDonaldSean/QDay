// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.CommandLine;

namespace QDay.Cli;

internal static class QDayCommandLine
{
    public static RootCommand Create() => new("Find what breaks on Q-Day.");
}

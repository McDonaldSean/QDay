// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Scanning;

namespace QDay.Cli;

/// <summary>Writes one progress line on standard error after each finished (scope, analyzer) pair.</summary>
internal sealed class ProgressLines(LineWriter error) : IProgress<ScanProgress>
{
    /// <summary>Writes <c>[{completed}/{total}] {scope kind} {scope display name, or the scope ID when there is none}</c>.</summary>
    /// <param name="value">The progress report.</param>
    public void Report(ScanProgress value)
    {
        var scope = value.Scope;
        var kind = scope is null ? "-" : ConsoleText.Field(scope.Kind);
        var name = scope is null ? "-" : ConsoleText.Field(string.IsNullOrEmpty(scope.DisplayName) ? scope.Id : scope.DisplayName);
        error.WriteLine($"[{ConsoleText.Number(value.PairsCompleted)}/{ConsoleText.Number(value.PairsTotal)}] {kind} {name}");
    }
}

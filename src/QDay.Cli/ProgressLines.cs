// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Scanning;

namespace QDay.Cli;

/// <summary>Writes one progress line on standard error after each finished (scope, analyzer) pair.</summary>
internal sealed class ProgressLines(LineWriter error) : IProgress<ScanProgress>
{
    /// <summary>
    /// Writes <c>[{completed}/{total}] {scope kind} {scope display name, or the scope ID when there is none}: {analyzer ID}</c>. The analyzer ID is left out, with the colon, when the report has none.
    /// A scope that several analyzers run on gets a line for each of them, and the analyzer tells the lines apart.
    /// </summary>
    /// <param name="value">The progress report.</param>
    public void Report(ScanProgress value)
    {
        var scope = value.Scope;
        var kind = scope is null ? "-" : ConsoleText.Field(scope.Kind);
        var name = scope is null ? "-" : ConsoleText.Field(string.IsNullOrEmpty(scope.DisplayName) ? scope.Id : scope.DisplayName);
        var analyzer = string.IsNullOrEmpty(value.AnalyzerId) ? string.Empty : ": " + ConsoleText.Field(value.AnalyzerId);
        error.WriteLine($"[{ConsoleText.Number(value.PairsCompleted)}/{ConsoleText.Number(value.PairsTotal)}] {kind} {name}{analyzer}");
    }
}

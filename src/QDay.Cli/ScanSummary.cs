// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Globalization;

using QDay.Core.Algorithms;
using QDay.Core.Milestones;
using QDay.Core.Model;

namespace QDay.Cli;

/// <summary>Formats the result of a scan as the text that <c>qday scan</c> prints on standard output.</summary>
internal static class ScanSummary
{
    private const string SignInHint = "Sign-in failed. Run \"az login\", or choose another way to sign in with --credential.";
    private static readonly string[] FindingHeader = ["Safety", "Asset", "Algorithm", "Migrate first", "Rule", "Resource"];

    private const string IncompleteHint = "The scan is incomplete: what could not be read is not in the results. \"qday permissions\" lists what the scan needs.";

    /// <summary>Formats the result.</summary>
    /// <param name="result">The scan result.</param>
    /// <param name="version">The version of the tool.</param>
    /// <param name="top">How many findings and skipped resources to list.</param>
    /// <param name="reportPaths">The full paths of the report files that were written.</param>
    /// <returns>The lines, without line ends.</returns>
    public static IReadOnlyList<string> Format(ScanResult result, string version, int top, IReadOnlyList<string> reportPaths)
    {
        var lines = new List<string>
        {
            "QDay " + ConsoleText.Sanitize(version),
            "Scan status: " + StatusText(result.Status),
            Quantum(result),
            $"Scopes: {ConsoleText.Number(DistinctScopes(result))}   Findings: {ConsoleText.Number(result.Findings.Count)}",
            MigrateFirst(result),
        };

        AddMilestones(lines, result);
        AddFindings(lines, result, top);
        AddNotRead(lines, result, top);
        AddNotResolved(lines, result);

        if (reportPaths.Count > 0)
        {
            lines.Add(string.Empty);
            lines.Add("Reports:");
            foreach (var path in reportPaths)
            {
                lines.Add("  " + ConsoleText.SanitizeMessage(path));
            }
        }

        AddHints(lines, result);
        return lines;
    }

    // ScanResult.Scopes has one outcome for each (scope, analyzer) pair; a scope is counted once, however many analyzers ran on it.
    private static int DistinctScopes(ScanResult result)
    {
        var scopes = new HashSet<(string, string, string)>();
        foreach (var outcome in result.Scopes)
        {
            scopes.Add((outcome.Scope.ProviderName, outcome.Scope.Kind, outcome.Scope.Id));
        }

        return scopes.Count;
    }

    private static string StatusText(ScanStatus status) => status switch
    {
        ScanStatus.Complete => "Complete",
        ScanStatus.Partial => "Partial",
        ScanStatus.NothingScanned => "NothingScanned",
        _ => "Unknown",
    };

    private static string SafetyText(QuantumSafety safety) => safety switch
    {
        QuantumSafety.Vulnerable => "Vulnerable",
        QuantumSafety.Weakened => "Weakened",
        QuantumSafety.Transitional => "Transitional",
        QuantumSafety.Safe => "Safe",
        _ => "Unknown",
    };

    private static string PriorityText(FindingPriority priority) => priority switch
    {
        FindingPriority.Critical => "critical",
        FindingPriority.High => "high",
        FindingPriority.Medium => "medium",
        FindingPriority.Low => "low",
        _ => "info",
    };

    private static string ReasonText(SkipReason reason) => reason switch
    {
        SkipReason.Forbidden => "Forbidden",
        SkipReason.AuthenticationFailed => "AuthenticationFailed",
        SkipReason.TenantMismatch => "TenantMismatch",
        SkipReason.NetworkDenied => "NetworkDenied",
        SkipReason.Unreachable => "Unreachable",
        SkipReason.Throttled => "Throttled",
        SkipReason.NotFound => "NotFound",
        SkipReason.Unsupported => "Unsupported",
        SkipReason.Error => "Error",
        _ => "Unknown",
    };

    private static string Quantum(ScanResult result)
    {
        var safe = 0;
        foreach (var asset in result.Assets)
        {
            if (asset.IsQuantumSafe)
            {
                safe++;
            }
        }

        return $"Quantum-safe: {ConsoleText.Number(safe)} of {ConsoleText.Number(result.Assets.Count)} assets";
    }

    private static string MigrateFirst(ScanResult result)
    {
        var counts = new Dictionary<FindingPriority, int>();
        foreach (var finding in result.Findings)
        {
            counts[finding.Priority] = counts.GetValueOrDefault(finding.Priority) + 1;
        }

        string Count(FindingPriority priority) => PriorityText(priority) + " " + ConsoleText.Number(counts.GetValueOrDefault(priority));

        return "Migrate first: " + string.Join(
            ", ",
            Count(FindingPriority.Critical),
            Count(FindingPriority.High),
            Count(FindingPriority.Medium),
            Count(FindingPriority.Low),
            Count(FindingPriority.Info));
    }

    // The dated milestones: for each, the number of assets it applies to (an asset counts for every milestone that applies to it), then the assets that are not
    // quantum-safe and have no date, then what the milestones are and where they come from. A scan without assets has nothing to count and prints none of it. The text is the one of the reports for people.
    private static void AddMilestones(List<string> lines, ScanResult result)
    {
        if (result.Assets.Count == 0)
        {
            return;
        }

        var rows = new List<IReadOnlyList<string>>();
        foreach (var tally in MilestoneCatalog.Tally(result.Assets))
        {
            var milestone = tally.Milestone;
            rows.Add(new[]
            {
                milestone.Date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
                ConsoleText.Number(tally.Assets),
                milestone.Title,
                "(" + milestone.Scope + ")",
            });
        }

        lines.Add(string.Empty);
        lines.Add("Dated milestones (assets each one applies to; an asset can count for several):");
        lines.AddRange(ConsoleText.Table(rows, "  "));
        if (result.Status != ScanStatus.Complete)
        {
            lines.Add("The scan is incomplete: resources that could not be read are not counted.");
        }

        lines.Add($"Assets that are not quantum-safe and have no dated milestone: {ConsoleText.Number(MilestoneCatalog.CountNotSafeWithoutMilestone(result.Assets))}");
        lines.Add("Deprecated means use is discouraged and carries risk; disallowed means it may no longer be used under that standard. A date \"after 2030\" is shown as 2030-12-31: the status starts on 2031-01-01.");
        lines.Add("The milestones for US federal systems apply only to US federal high value assets and high-impact systems, not to national security systems.");
        lines.Add("They do not change the findings or the scores, and they are not a statement of compliance.");
        lines.Add("Dates as published in these sources; QDay's list was last updated " + MilestoneCatalog.AsOf.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) + ":");
        foreach (var source in MilestoneCatalog.Sources)
        {
            lines.Add("  " + source.Name + ": " + source.Url);
        }
    }

    private static void AddFindings(List<string> lines, ScanResult result, int top)
    {
        if (result.Findings.Count == 0 || top <= 0)
        {
            return;
        }

        var assets = new Dictionary<string, CryptoAsset>(StringComparer.Ordinal);
        foreach (var asset in result.Assets)
        {
            assets.TryAdd(asset.Id, asset);
        }

        var shown = Math.Min(top, result.Findings.Count);
        var rows = new List<IReadOnlyList<string>>(shown + 1)
        {
            FindingHeader,
        };

        for (var i = 0; i < shown; i++)
        {
            var finding = result.Findings[i];
            assets.TryGetValue(finding.AssetId, out var asset);
            rows.Add(new[]
            {
                SafetyText(asset?.Safety ?? finding.Safety),
                ConsoleText.Field(asset?.Name),
                ConsoleText.Field(finding.Algorithm.Algorithm.Name),
                PriorityText(finding.Priority) + " (" + ConsoleText.Number(finding.Score) + ")",
                ConsoleText.Field(finding.RuleId),
                ConsoleText.Field(asset?.Location.ResourceId),
            });
        }

        lines.Add(string.Empty);
        lines.Add($"Not quantum-safe, in the order to migrate ({ConsoleText.Number(shown)} of {ConsoleText.Number(result.Findings.Count)} findings):");
        lines.AddRange(ConsoleText.Table(rows, "  "));
    }

    private static void AddNotRead(List<string> lines, ScanResult result, int top)
    {
        if (result.Skipped.Count == 0)
        {
            return;
        }

        var counts = new Dictionary<(string Reason, string ErrorCode), int>();
        foreach (var skipped in result.Skipped)
        {
            var key = (ReasonText(skipped.Reason), skipped.ErrorCode ?? string.Empty);
            counts[key] = counts.GetValueOrDefault(key) + 1;
        }

        var ordered = counts
            .OrderByDescending(pair => pair.Value)
            .ThenBy(pair => pair.Key.Reason, StringComparer.Ordinal)
            .ThenBy(pair => pair.Key.ErrorCode, StringComparer.Ordinal);

        lines.Add(string.Empty);
        lines.Add($"Not read ({ConsoleText.Number(result.Skipped.Count)}):");
        foreach (var (key, count) in ordered)
        {
            lines.Add($"  {ConsoleText.Number(count)}  {key.Reason}  {ConsoleText.Field(key.ErrorCode)}");
        }

        var shown = Math.Min(Math.Max(top, 0), result.Skipped.Count);
        for (var i = 0; i < shown; i++)
        {
            var skipped = result.Skipped[i];
            lines.Add($"  {ReasonText(skipped.Reason)}  {ConsoleText.Field(skipped.ErrorCode)}  {ConsoleText.Field(skipped.ResourceType)}  {ConsoleText.Field(skipped.ResourceId)}");
        }

        if (shown < result.Skipped.Count)
        {
            lines.Add($"  ... and {ConsoleText.Number(result.Skipped.Count - shown)} more");
        }
    }

    private static void AddNotResolved(List<string> lines, ScanResult result)
    {
        if (result.UnresolvedTargets.Count == 0)
        {
            return;
        }

        lines.Add(string.Empty);
        lines.Add($"Not resolved ({ConsoleText.Number(result.UnresolvedTargets.Count)}):");
        foreach (var target in result.UnresolvedTargets)
        {
            lines.Add($"  {ReasonText(target.Reason)}  {ConsoleText.Field(target.ErrorCode)}  {ConsoleText.Field(target.Kind)}  {ConsoleText.Field(target.Id)}");
        }
    }

    private static void AddHints(List<string> lines, ScanResult result)
    {
        var signInFailed = result.Skipped.Any(s => s.Reason == SkipReason.AuthenticationFailed)
            || result.UnresolvedTargets.Any(t => t.Reason == SkipReason.AuthenticationFailed);
        var incomplete = result.Status != ScanStatus.Complete;
        if (!signInFailed && !incomplete)
        {
            return;
        }

        lines.Add(string.Empty);
        if (signInFailed)
        {
            lines.Add(SignInHint);
        }

        if (incomplete)
        {
            lines.Add(IncompleteHint);
        }
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text;

using QDay.Core.Milestones;
using QDay.Core.Model;

namespace QDay.Reporting;

/// <summary>
/// Writes a report as a Markdown document: an executive summary (the scan status, the assets by dated milestone and the sources of the milestones), a summary, the findings to migrate first with their details, every finding, what could
/// not be read and the scopes that were scanned. The file is UTF-8 without a byte order mark and every line ends with LF.
/// </summary>
/// <remarks>
/// Names, IDs, subjects, issuers, titles, descriptions and error codes come from certificates and cloud resources that someone else
/// may control, and the document is rendered by GitHub, by editors and by ticket systems. So every such value that is not null or
/// empty is written as a code span, on one line, and never as markup: it cannot become a link, an image, a mention, a heading, HTML
/// or a new table cell. A null or empty value is written as <c>-</c>, which is not a code span.
/// A value is changed only where that is needed for this. Control characters become spaces. Characters that are invisible by
/// default become <c>?</c>, so that a reader sees everything that a program reads: format characters (such as zero-width characters
/// and bidirectional overrides), line and paragraph separators, variation selectors, the Hangul fillers, the tag characters
/// U+E0000 to U+E007F, which mirror ASCII and could hide a sentence, and the few other code points that Unicode lists as
/// ignorable by default. An unpaired surrogate also becomes <c>?</c>. In a table cell a <c>|</c> is escaped. A program that
/// parses the file must expect this.
/// </remarks>
public sealed class MarkdownReportWriter : ReportWriter
{
    /// <summary>The number of findings that the shortlist and the details hold.</summary>
    public const int TopFindingCount = 20;

    private const string Missing = "-";

    /// <inheritdoc/>
    public override string Format => "md";

    /// <inheritdoc/>
    public override string DefaultFileName => "qday-report.md";

    /// <inheritdoc/>
    protected override async Task WriteCoreAsync(ScanReport report, Stream output, CancellationToken cancellationToken)
    {
        // The writer is never disposed (see ReportText.CreateWriter): the only flush is the one at the end, with the token.
        var lines = new LineWriter(ReportText.CreateWriter(output), cancellationToken);
        var result = report.Result;

        await WriteHeaderAsync(lines, report).ConfigureAwait(false);
        await WriteExecutiveSummaryAsync(lines, result).ConfigureAwait(false);
        await WriteSummaryAsync(lines, result).ConfigureAwait(false);

        var shown = Math.Min(TopFindingCount, result.Findings.Count);
        if (result.Findings.Count > 0)
        {
            await WriteShortlistAsync(lines, report, shown).ConfigureAwait(false);
            await WriteDetailsAsync(lines, report, shown).ConfigureAwait(false);
            await WriteAllFindingsAsync(lines, report).ConfigureAwait(false);
        }

        await WriteNotReadAsync(lines, result).ConfigureAwait(false);
        await WriteNotResolvedAsync(lines, result).ConfigureAwait(false);
        await WriteScopesAsync(lines, result).ConfigureAwait(false);
        await WriteHowToReadAsync(lines, result).ConfigureAwait(false);

        await lines.FlushAsync().ConfigureAwait(false);
    }

    // Writes one value from the scan as a Markdown code span on one line. Values come from certificates and cloud resources that
    // someone else may control, and the report is rendered by GitHub, by editors and by ticket systems, so a value must never
    // become a link, an image, a mention, a heading, HTML or a new table cell. Inside a code span none of the first five can happen,
    // as long as the span cannot be closed early and the line cannot be broken. Step 1: a null or empty value is "-". Step 2: a
    // control character (CR, LF and tab too) becomes a space and so cannot break the line. A character that is invisible by
    // default becomes "?" (see ReportText.IsHidden: format characters such as bidirectional overrides and zero-width characters,
    // line and paragraph separators, variation selectors, fillers, and the tag characters U+E0000 to U+E007F), because it can hide
    // or reorder text, or carry a message that no reader sees and every program reads. The decision is made by code point: a valid
    // surrogate pair is one code point (so a tag character, which is a pair, is replaced by one "?"), and a surrogate without its
    // partner is also "?". Step 3: GitHub splits a table row at every "|" that is not escaped, also inside a code span, and
    // renderers disagree about what escaped means when several backslashes come first (one pairs them from the left, another looks
    // only at the character before the "|"). An odd number of backslashes before the "|" is an escaped pipe for both, so a run of n
    // backslashes before a "|" becomes 2n + 1 backslashes. Step 4: the delimiter is a run of backticks longer than any run in the
    // value, so the value cannot close the span; a value that starts or ends with a backtick gets a space on both sides, so that
    // the delimiter and the value cannot merge. Nothing else is changed and nothing is cut.
    internal static string CodeSpan(string? value, bool inTable = false)
    {
        if (string.IsNullOrEmpty(value))
        {
            return Missing;
        }

        var body = new StringBuilder(value.Length + 8);
        var backslashes = 0;
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            if (char.IsHighSurrogate(c) && i + 1 < value.Length && char.IsLowSurrogate(value[i + 1]))
            {
                var low = value[++i];
                if (ReportText.IsHidden(char.ConvertToUtf32(c, low)))
                {
                    body.Append('?');
                }
                else
                {
                    body.Append(c).Append(low);
                }

                backslashes = 0;
            }
            else if (c == '|' && inTable)
            {
                body.Append('\\', backslashes + 1).Append('|');
                backslashes = 0;
            }
            else if (c == '\\')
            {
                body.Append(c);
                backslashes++;
            }
            else
            {
                body.Append(char.IsControl(c) ? ' ' : char.IsSurrogate(c) || ReportText.IsHidden(c) ? '?' : c);
                backslashes = 0;
            }
        }

        var longestRun = 0;
        var run = 0;
        for (var i = 0; i < body.Length; i++)
        {
            run = body[i] == '`' ? run + 1 : 0;
            longestRun = Math.Max(longestRun, run);
        }

        var delimiter = new string('`', longestRun + 1);
        var pad = body[0] == '`' || body[^1] == '`' ? " " : string.Empty;
        return delimiter + pad + body + pad + delimiter;
    }

    private static string Cell(string? value) => CodeSpan(value, inTable: true);

    private static string Number(int value) => value.ToString(CultureInfo.InvariantCulture);

    // A count of exactly 1 takes the singular; every other count, 0 included, takes the plural.
    private static string Resources(int count) => Number(count) + (count == 1 ? " resource" : " resources");

    private static string Targets(int count) => Number(count) + (count == 1 ? " target" : " targets");

    private static string Day(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    private static string Moment(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);

    private static string StatusText(ScanStatus status) => status switch
    {
        ScanStatus.Complete => "Complete",
        ScanStatus.Partial => "Partial",
        ScanStatus.NothingScanned => "Nothing scanned",
        _ => "Unknown",
    };

    private static string AssetName(CryptoAsset? asset) => asset is null ? Missing : Cell(asset.Name);

    private static string ResourceCell(Finding finding, CryptoAsset? asset) => Cell(asset is null ? finding.AssetId : asset.Location.ResourceId);

    private static async Task WriteHeaderAsync(LineWriter lines, ScanReport report)
    {
        await lines.LineAsync("# QDay report").ConfigureAwait(false);
        await lines.PartAsync().ConfigureAwait(false);
        var result = report.Result;
        await lines.LineAsync(
            "Written by " + CodeSpan(report.ToolName) + " " + CodeSpan(report.ToolVersion) + ". Scan finished " + Moment(result.CompletedAt)
            + " UTC. Status: **" + StatusText(result.Status) + "**.").ConfigureAwait(false);

        if (result.Status != ScanStatus.Complete)
        {
            await lines.PartAsync().ConfigureAwait(false);
            await lines.LineAsync(
                "> **The scan is incomplete.** " + Resources(result.Skipped.Count) + " and " + Targets(result.UnresolvedTargets.Count)
                + " could not be read. What could not be").ConfigureAwait(false);
            await lines.LineAsync("> read is not in the results: see \"Not read\" and \"Not resolved\" below.").ConfigureAwait(false);
        }
    }

    private static async Task WriteExecutiveSummaryAsync(LineWriter lines, ScanResult result)
    {
        var safe = ScanFacts.QuantumSafeAssets(result);
        var priorities = ScanFacts.PriorityCounts(result);
        await lines.PartAsync().ConfigureAwait(false);
        await lines.LineAsync("## Executive summary").ConfigureAwait(false);
        await lines.LineAsync(string.Empty).ConfigureAwait(false);
        await lines.LineAsync(
            "- Scan: **" + StatusText(result.Status) + "**. " + (ScanFacts.IsIncomplete(result)
                ? Resources(result.Skipped.Count) + " and " + Targets(result.UnresolvedTargets.Count) + " could not be read, so what they hold is not counted below."
                : "Everything that was asked for was read."))
            .ConfigureAwait(false);
        await lines.LineAsync(
            "- Assets examined: " + Number(result.Assets.Count) + ". Quantum-safe: " + Number(safe) + ". Not quantum-safe: " + Number(result.Assets.Count - safe) + ".")
            .ConfigureAwait(false);
        await lines.LineAsync(
            "- Migrate first, findings by priority: " + Number(priorities[0]) + " critical, " + Number(priorities[1]) + " high, " + Number(priorities[2])
            + " medium, " + Number(priorities[3]) + " low, " + Number(priorities[4]) + " informational.").ConfigureAwait(false);
        await lines.LineAsync(string.Empty).ConfigureAwait(false);
        await lines.LineAsync("**Dated milestones**").ConfigureAwait(false);
        await lines.LineAsync(string.Empty).ConfigureAwait(false);
        await lines.LineAsync(ReportText.MilestoneIntro).ConfigureAwait(false);
        await lines.LineAsync(string.Empty).ConfigureAwait(false);
        await lines.LineAsync("| Date | Milestone | Applies to | Assets |").ConfigureAwait(false);
        await lines.LineAsync("| --- | --- | --- | ---: |").ConfigureAwait(false);
        foreach (var tally in ScanFacts.MilestoneTally(result))
        {
            var milestone = tally.Milestone;
            await lines.LineAsync("| " + ReportText.MilestoneDay(milestone) + " | " + milestone.Title + " | " + milestone.Scope + " | " + Number(tally.Assets) + " |")
                .ConfigureAwait(false);
        }

        var open = ScanFacts.NotSafeWithoutMilestone(result);
        await lines.LineAsync(string.Empty).ConfigureAwait(false);
        await lines.LineAsync(
            "Assets that are not quantum-safe and have no dated milestone: " + Number(open)
            + (open == 0 ? "." : ". These use an algorithm that QDay does not recognise, a weakened one or a hybrid. They still need a person to look at them."))
            .ConfigureAwait(false);
        await lines.LineAsync(string.Empty).ConfigureAwait(false);
        await lines.LineAsync(ReportText.MilestoneCaveat).ConfigureAwait(false);
        await lines.LineAsync(string.Empty).ConfigureAwait(false);
        await lines.LineAsync("Sources, checked " + ReportText.MilestoneAsOf() + ":").ConfigureAwait(false);
        await lines.LineAsync(string.Empty).ConfigureAwait(false);
        foreach (var source in MilestoneCatalog.Sources)
        {
            await lines.LineAsync("- " + source.Name + ": <" + source.Url + ">").ConfigureAwait(false);
        }
    }

    private static async Task WriteSummaryAsync(LineWriter lines, ScanResult result)
    {
        int critical = 0, high = 0, medium = 0, low = 0, info = 0;
        int confidentiality = 0, authentication = 0, unknownExposure = 0;
        int customer = 0, provider = 0, unknownFixer = 0;
        foreach (var finding in result.Findings)
        {
            switch (finding.Priority)
            {
                case FindingPriority.Critical: critical++; break;
                case FindingPriority.High: high++; break;
                case FindingPriority.Medium: medium++; break;
                case FindingPriority.Low: low++; break;
                case FindingPriority.Info: info++; break;
            }

            switch (finding.Exposure)
            {
                case ExposureType.Confidentiality: confidentiality++; break;
                case ExposureType.Authentication: authentication++; break;
                case ExposureType.Unknown: unknownExposure++; break;
            }

            switch (finding.Remediability)
            {
                case Remediability.CustomerControlled: customer++; break;
                case Remediability.ProviderControlled: provider++; break;
                case Remediability.Unknown: unknownFixer++; break;
            }
        }

        await lines.PartAsync().ConfigureAwait(false);
        await lines.LineAsync("## Summary").ConfigureAwait(false);
        await lines.LineAsync(string.Empty).ConfigureAwait(false);
        await lines.LineAsync("- Quantum-safe assets: " + Number(ScanFacts.QuantumSafeAssets(result)) + " of " + Number(result.Assets.Count)).ConfigureAwait(false);
        await lines.LineAsync(
            "- Findings: " + Number(result.Findings.Count) + " (" + Number(critical) + " critical, " + Number(high) + " high, " + Number(medium)
            + " medium, " + Number(low) + " low, " + Number(info) + " informational)").ConfigureAwait(false);
        await lines.LineAsync(
            "- Exposure: " + Number(confidentiality) + " confidentiality, " + Number(authentication) + " authentication, " + Number(unknownExposure)
            + " unknown").ConfigureAwait(false);
        await lines.LineAsync(
            "- Who can fix it: " + Number(customer) + " customer-controlled, " + Number(provider) + " provider-controlled, " + Number(unknownFixer)
            + " unknown").ConfigureAwait(false);
        await lines.LineAsync("- Scopes scanned: " + Number(ScanFacts.DistinctScopes(result))).ConfigureAwait(false);
        await lines.LineAsync("- Not read: " + Resources(result.Skipped.Count) + ", " + Targets(result.UnresolvedTargets.Count))
            .ConfigureAwait(false);
    }

    private static string ShortlistSentence(int shown, int total) =>
        total == 1 ? "The only finding."
        : shown == total ? "All " + Number(total) + " findings, highest-ranked first."
        : "The " + Number(shown) + " highest-ranked of " + Number(total) + " findings.";

    private static async Task WriteShortlistAsync(LineWriter lines, ScanReport report, int shown)
    {
        var findings = report.Result.Findings;
        await lines.PartAsync().ConfigureAwait(false);
        await lines.LineAsync("## What to migrate first").ConfigureAwait(false);
        await lines.LineAsync(string.Empty).ConfigureAwait(false);
        await lines.LineAsync(ShortlistSentence(shown, findings.Count)).ConfigureAwait(false);
        await lines.LineAsync(string.Empty).ConfigureAwait(false);
        await lines.LineAsync("| # | Priority | Score | Asset | Algorithm | Resource |").ConfigureAwait(false);
        await lines.LineAsync("| ---: | --- | ---: | --- | --- | --- |").ConfigureAwait(false);
        for (var i = 0; i < shown; i++)
        {
            var finding = findings[i];
            var asset = report.FindAsset(finding.AssetId);
            await lines.LineAsync(
                "| " + Number(i + 1) + " | " + ReportText.EnumText(finding.Priority) + " | " + Number(finding.Score) + " | " + AssetName(asset) + " | "
                + Cell(finding.Algorithm.Algorithm.Name) + " | " + ResourceCell(finding, asset) + " |").ConfigureAwait(false);
        }
    }

    private static async Task WriteDetailsAsync(LineWriter lines, ScanReport report, int shown)
    {
        await lines.PartAsync().ConfigureAwait(false);
        await lines.LineAsync("## Details of the top findings").ConfigureAwait(false);
        for (var i = 0; i < shown; i++)
        {
            var finding = report.Result.Findings[i];
            var asset = report.FindAsset(finding.AssetId);
            await lines.PartAsync().ConfigureAwait(false);
            await lines.LineAsync("### " + Number(i + 1) + ". " + (asset is null ? Missing : CodeSpan(asset.Name))).ConfigureAwait(false);
            await lines.LineAsync(string.Empty).ConfigureAwait(false);
            await lines.LineAsync("- Finding: " + CodeSpan(finding.RuleId) + " " + CodeSpan(finding.Title)).ConfigureAwait(false);
            if (!string.IsNullOrEmpty(finding.Description))
            {
                await lines.LineAsync("- " + CodeSpan(finding.Description)).ConfigureAwait(false);
            }

            await lines.LineAsync("- Priority: " + ReportText.EnumText(finding.Priority) + " (score " + Number(finding.Score) + ")").ConfigureAwait(false);
            await lines.LineAsync(
                "- Algorithm: " + CodeSpan(finding.Algorithm.Algorithm.Name) + ", used as " + ReportText.EnumText(finding.Algorithm.Role) + "; "
                + ReportText.EnumText(finding.Safety)).ConfigureAwait(false);
            await lines.LineAsync(
                "- Exposure: " + ReportText.EnumText(finding.Exposure) + ". Who can fix it: " + ReportText.EnumText(finding.Remediability) + ".")
                .ConfigureAwait(false);
            await lines.LineAsync(
                "- Resource: " + (asset is null ? CodeSpan(finding.AssetId) : CodeSpan(asset.Location.ResourceId) + " (" + CodeSpan(asset.Location.ResourceType) + ")"))
                .ConfigureAwait(false);

            if (asset?.Certificate is { } certificate)
            {
                await lines.LineAsync(
                    "- Certificate: subject " + CodeSpan(certificate.Subject) + ", issuer " + CodeSpan(certificate.Issuer) + ", valid "
                    + Day(certificate.NotBefore) + " to " + Day(certificate.NotAfter) + (certificate.IsCertificateAuthority ? ", certificate authority" : string.Empty))
                    .ConfigureAwait(false);
                await lines.LineAsync("- SHA-256 thumbprint: " + CodeSpan(certificate.Sha256Thumbprint)).ConfigureAwait(false);
            }

            if (finding.Factors.Count > 0)
            {
                await lines.LineAsync(string.Empty).ConfigureAwait(false);
                await lines.LineAsync("| Points | Factor | Why |").ConfigureAwait(false);
                await lines.LineAsync("| ---: | --- | --- |").ConfigureAwait(false);
                foreach (var factor in finding.Factors)
                {
                    await lines.LineAsync("| " + Number(factor.Points) + " | " + Cell(factor.Name) + " | " + Cell(factor.Reason) + " |").ConfigureAwait(false);
                }
            }
        }
    }

    private static async Task WriteAllFindingsAsync(LineWriter lines, ScanReport report)
    {
        await lines.PartAsync().ConfigureAwait(false);
        await lines.LineAsync("## All findings").ConfigureAwait(false);
        await lines.LineAsync(string.Empty).ConfigureAwait(false);
        await lines.LineAsync("| # | Priority | Score | Rule | Asset | Algorithm | Exposure | Resource |").ConfigureAwait(false);
        await lines.LineAsync("| ---: | --- | ---: | --- | --- | --- | --- | --- |").ConfigureAwait(false);
        var number = 0;
        foreach (var finding in report.Result.Findings)
        {
            number++;
            var asset = report.FindAsset(finding.AssetId);
            await lines.LineAsync(
                "| " + Number(number) + " | " + ReportText.EnumText(finding.Priority) + " | " + Number(finding.Score) + " | " + Cell(finding.RuleId) + " | "
                + AssetName(asset) + " | " + Cell(finding.Algorithm.Algorithm.Name) + " | " + ReportText.EnumText(finding.Exposure) + " | "
                + ResourceCell(finding, asset) + " |").ConfigureAwait(false);
        }
    }

    private static async Task WriteNotReadAsync(LineWriter lines, ScanResult result)
    {
        if (result.Skipped.Count == 0)
        {
            return;
        }

        await lines.PartAsync().ConfigureAwait(false);
        await lines.LineAsync("## Not read").ConfigureAwait(false);
        await lines.LineAsync(string.Empty).ConfigureAwait(false);
        await lines.LineAsync("| Reason | Error code | Resource type | Resource |").ConfigureAwait(false);
        await lines.LineAsync("| --- | --- | --- | --- |").ConfigureAwait(false);
        foreach (var skipped in result.Skipped)
        {
            await lines.LineAsync(
                "| " + ReportText.EnumText(skipped.Reason) + " | " + Cell(skipped.ErrorCode) + " | " + Cell(skipped.ResourceType) + " | " + Cell(skipped.ResourceId) + " |")
                .ConfigureAwait(false);
        }
    }

    private static async Task WriteNotResolvedAsync(LineWriter lines, ScanResult result)
    {
        if (result.UnresolvedTargets.Count == 0)
        {
            return;
        }

        await lines.PartAsync().ConfigureAwait(false);
        await lines.LineAsync("## Not resolved").ConfigureAwait(false);
        await lines.LineAsync(string.Empty).ConfigureAwait(false);
        await lines.LineAsync("| Reason | Error code | Kind | Target |").ConfigureAwait(false);
        await lines.LineAsync("| --- | --- | --- | --- |").ConfigureAwait(false);
        foreach (var target in result.UnresolvedTargets)
        {
            await lines.LineAsync(
                "| " + ReportText.EnumText(target.Reason) + " | " + Cell(target.ErrorCode) + " | " + Cell(target.Kind) + " | " + Cell(target.Id) + " |")
                .ConfigureAwait(false);
        }
    }

    private static async Task WriteScopesAsync(LineWriter lines, ScanResult result)
    {
        if (result.Scopes.Count == 0)
        {
            return;
        }

        await lines.PartAsync().ConfigureAwait(false);
        await lines.LineAsync("## Scopes").ConfigureAwait(false);
        await lines.LineAsync(string.Empty).ConfigureAwait(false);
        await lines.LineAsync("| Scope | Kind | Analyzer | Status | Examined | Skipped | Assets |").ConfigureAwait(false);
        await lines.LineAsync("| --- | --- | --- | --- | ---: | ---: | ---: |").ConfigureAwait(false);
        foreach (var outcome in result.Scopes)
        {
            var scope = outcome.Scope;

            // The scope is shown by its display name, or by its ID when the display name is null, empty or white space.
            await lines.LineAsync(
                "| " + Cell(string.IsNullOrWhiteSpace(scope.DisplayName) ? scope.Id : scope.DisplayName) + " | " + Cell(scope.Kind) + " | "
                + Cell(outcome.AnalyzerId) + " | " + ReportText.EnumText(outcome.Status) + " | " + Number(outcome.ResourcesExamined) + " | "
                + Number(outcome.ResourcesSkipped) + " | " + Number(outcome.AssetsFound) + " |").ConfigureAwait(false);
        }
    }

    private static async Task WriteHowToReadAsync(LineWriter lines, ScanResult result)
    {
        var w = result.Weights;
        await lines.PartAsync().ConfigureAwait(false);
        await lines.LineAsync("## How to read this report").ConfigureAwait(false);
        await lines.LineAsync(string.Empty).ConfigureAwait(false);
        await lines.LineAsync("QDay reads the configuration of cloud resources. It does not see which protocols are negotiated").ConfigureAwait(false);
        await lines.LineAsync("at run time or what cryptography an application uses in its own code. A report without findings").ConfigureAwait(false);
        await lines.LineAsync("does not mean an estate without quantum-vulnerable cryptography.").ConfigureAwait(false);
        await lines.LineAsync(string.Empty).ConfigureAwait(false);
        await lines.LineAsync("A finding's score is the sum of its factors, kept between 0 and 100. This scan used these points:").ConfigureAwait(false);
        await lines.LineAsync(
            "quantum-vulnerable algorithm " + Number(w.VulnerableAlgorithm) + ", unrecognised algorithm " + Number(w.UnknownAlgorithm)
            + ",").ConfigureAwait(false);
        await lines.LineAsync(
            "weakened algorithm " + Number(w.WeakenedAlgorithm) + ", hybrid algorithm " + Number(w.TransitionalAlgorithm) + ", confidentiality")
            .ConfigureAwait(false);
        await lines.LineAsync(
            "exposure " + Number(w.ConfidentialityExposure) + ", authentication exposure " + Number(w.AuthenticationExposure) + ", certificate")
            .ConfigureAwait(false);
        await lines.LineAsync(
            "authority " + Number(w.CertificateAuthority) + ", valid beyond " + Number(w.HorizonYear) + " " + Number(w.ValidBeyondHorizon)
            + ", expired " + Number(w.Expired) + ".").ConfigureAwait(false);
        await lines.LineAsync(
            "Priorities start at these scores: critical " + Number(w.CriticalThreshold) + ", high " + Number(w.HighThreshold) + ", medium")
            .ConfigureAwait(false);
        await lines.LineAsync(Number(w.MediumThreshold) + ", low " + Number(w.LowThreshold) + ".").ConfigureAwait(false);
    }

    // Writes lines that end with LF, checking the token before each line and passing it to the stream write.
    private sealed class LineWriter(StreamWriter writer, CancellationToken cancellationToken)
    {
        private readonly StringBuilder _line = new();
        private bool _any;

        public Task LineAsync(string text)
        {
            cancellationToken.ThrowIfCancellationRequested();
            _any = true;
            _line.Clear().Append(text).Append('\n');
            return writer.WriteAsync(_line, cancellationToken);
        }

        // Starts a part: one empty line, except before the first line of the document.
        public Task PartAsync() => _any ? LineAsync(string.Empty) : Task.CompletedTask;

        public Task FlushAsync() => writer.FlushAsync(cancellationToken);
    }
}

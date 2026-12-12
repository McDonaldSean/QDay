// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Security.Cryptography;
using System.Text;

using QDay.Core.Milestones;
using QDay.Core.Model;
using QDay.Core.Scoring;

namespace QDay.Reporting;

/// <summary>
/// Writes a report as one HTML file that needs nothing else: an executive summary (the scan status, the assets by dated milestone and the sources of the milestones), an overview with two charts (the priority of the findings, with how
/// they split by exposure and by who can fix them, and the findings by algorithm), the findings in a table that can be sorted and
/// filtered, what could not be read, the scopes that were scanned and what each kind of finding means. The file is UTF-8 without a
/// byte order mark and every line ends with LF.
/// </summary>
/// <remarks>
/// <para>
/// The file loads nothing. The style sheet and the script are inside it, the charts are SVG that the writer draws, and its content
/// security policy allows that one style sheet and that one script by their hashes and nothing else. The report is complete without
/// the script, which only sorts and filters what the document already holds.
/// </para>
/// <para>
/// Names, IDs, subjects, issuers, titles, descriptions and error codes come from certificates and cloud resources that someone else
/// may control. Every such value is written as the text of a <c>bdi</c> element and nowhere else: never as markup, never in an
/// attribute, never in the style sheet or the script. A null or empty value is written as <c>-</c>, with three exceptions: a description
/// that is null or empty is left out, a scope whose display name is null, empty or white space is shown by its ID, and the line under a
/// finding, which names the resource, shows the ID of the asset when the resource ID is null or empty. As in the Markdown report,
/// control characters become spaces, and characters that are invisible by default and unpaired surrogates become <c>?</c>, so that a
/// reader sees everything that a program reads. A program that parses the file must expect this.
/// </para>
/// </remarks>
public sealed class HtmlReportWriter : ReportWriter
{
    /// <summary>The number of rows of the chart of algorithms: with more algorithms, the last row sums the rest.</summary>
    internal const int TopAlgorithmCount = 8;

    // The style sheet and the script with LF line ends, as they are written. The hashes of the content security policy are computed
    // from exactly these two texts.
    private static readonly string StyleText = HtmlReportAssets.StyleSheet.ReplaceLineEndings("\n");
    private static readonly string ScriptText = HtmlReportAssets.Script.ReplaceLineEndings("\n");

    // Everything before the first part of the body, and everything after the last one. They do not depend on the report.
    private static readonly string Head = BuildHead();
    private static readonly string Tail = "<script>" + ScriptText + "</script>\n</body>\n</html>\n";

    // The slots are the places of a priority in the charts: slot 0 is Critical, 1 High, 2 Medium, 3 Low, 4 Info, and slot 5 collects
    // every value outside the enum. A slot k holds the priority 4 - k.
    private static readonly string[] PriorityNames = ["Info", "Low", "Medium", "High", "Critical"];

    /// <inheritdoc/>
    public override string Format => "html";

    /// <inheritdoc/>
    public override string DefaultFileName => "qday-report.html";

    /// <inheritdoc/>
    protected override async Task WriteCoreAsync(ScanReport report, Stream output, CancellationToken cancellationToken)
    {
        // The writer is never disposed (see ReportText.CreateWriter): the only flush is the one at the end, with the token.
        var parts = new PartWriter(ReportText.CreateWriter(output), cancellationToken);
        var f = new Facts(report);

        await parts.WriteAsync(Head).ConfigureAwait(false);
        await parts.WriteAsync(Header(report, f)).ConfigureAwait(false);
        foreach (var part in ExecutiveSummary(report, f))
        {
            await parts.WriteAsync(part).ConfigureAwait(false);
        }

        await parts.WriteAsync(Tiles(report, f)).ConfigureAwait(false);
        if (report.Result.Findings.Count > 0)
        {
            foreach (var part in Overview(report, f))
            {
                await parts.WriteAsync(part).ConfigureAwait(false);
            }

            foreach (var part in Findings(report, f))
            {
                await parts.WriteAsync(part).ConfigureAwait(false);
            }
        }
        else
        {
            await parts.WriteAsync("<section aria-labelledby=\"h-findings\">\n<h2 id=\"h-findings\">Findings</h2>\n<p class=\"lead\">No findings.</p>\n</section>\n").ConfigureAwait(false);
        }

        foreach (var part in NotRead(report))
        {
            await parts.WriteAsync(part).ConfigureAwait(false);
        }

        foreach (var part in NotResolved(report))
        {
            await parts.WriteAsync(part).ConfigureAwait(false);
        }

        foreach (var part in Scopes(report))
        {
            await parts.WriteAsync(part).ConfigureAwait(false);
        }

        if (report.Result.Findings.Count > 0)
        {
            await parts.WriteAsync(Rules(f)).ConfigureAwait(false);
        }

        await parts.WriteAsync(HowToRead(report)).ConfigureAwait(false);
        await parts.WriteAsync("</main>\n").ConfigureAwait(false);
        await parts.WriteAsync(Tail).ConfigureAwait(false);

        await parts.FlushAsync().ConfigureAwait(false);
    }

    // ------------------------------------------------------------------------------------------------------------------ text

    // Exactly five replacements. Nothing else is changed.
    private static string Esc(string text)
    {
        var first = text.AsSpan().IndexOfAny("&<>\"'");
        if (first < 0)
        {
            return text;
        }

        var escaped = new StringBuilder(text.Length + 16).Append(text, 0, first);
        for (var i = first; i < text.Length; i++)
        {
            var c = text[i];
            switch (c)
            {
                case '&':
                    escaped.Append("&amp;");
                    break;
                case '<':
                    escaped.Append("&lt;");
                    break;
                case '>':
                    escaped.Append("&gt;");
                    break;
                case '"':
                    escaped.Append("&quot;");
                    break;
                case '\'':
                    escaped.Append("&#39;");
                    break;
                default:
                    escaped.Append(c);
                    break;
            }
        }

        return escaped.ToString();
    }

    // A value from the scan: the text of a bdi element and nothing else. Null or empty is "-". This is the only way a value from the
    // scan reaches the document.
    private static string Value(string? value) =>
        string.IsNullOrEmpty(value) ? "-" : "<bdi>" + Esc(ReportText.Visible(value)) + "</bdi>";

    // Text that the writer owns (rule texts, labels built from numbers).
    private static string Text(string text) => Esc(text);

    private static string Num(int n) => n.ToString(CultureInfo.InvariantCulture);

    private static string Num(long n) => n.ToString(CultureInfo.InvariantCulture);

    private static string Pad(long n, int width = 2) => n.ToString(CultureInfo.InvariantCulture).PadLeft(width, '0');

    private static string Day(DateTimeOffset d) => d.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    private static string Moment(DateTimeOffset d) => d.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);

    private static string Plural(int count, string one, string many) => Num(count) + " " + (count == 1 ? one : many);

    // "a", "a and b", "a, b and c".
    private static string ListOf(List<string> items) =>
        items.Count < 3
            ? string.Join(" and ", items)
            : string.Join(", ", items.GetRange(0, items.Count - 1)) + " and " + items[^1];

    // "CustomerControlled" -> "Customer controlled". A number (an enum value without a name) stays as it is.
    private static string Words(string name)
    {
        var words = new StringBuilder(name.Length + 4);
        for (var i = 0; i < name.Length; i++)
        {
            var c = name[i];
            if (i > 0 && c is >= 'A' and <= 'Z' && name[i - 1] is (>= 'a' and <= 'z') or (>= '0' and <= '9'))
            {
                words.Append(' ').Append((char)(c + ('a' - 'A')));
            }
            else
            {
                words.Append(c);
            }
        }

        return words.ToString();
    }

    // ------------------------------------------------------------------------------------------------------------------ enums

    private static string Label<T>(T value)
        where T : struct, Enum =>
        Words(ReportText.EnumText(value));

    private static string Label(Remediability value) => value switch
    {
        Remediability.CustomerControlled => "Customer-controlled",
        Remediability.ProviderControlled => "Provider-controlled",
        _ => Words(ReportText.EnumText(value)),
    };

    private static int SlotOf(FindingPriority priority) =>
        priority is >= FindingPriority.Info and <= FindingPriority.Critical ? 4 - (int)priority : 5;

    private static string SlotClass(int slot) => slot == 5 ? "px" : "p" + Num(4 - slot);

    private static string SlotName(int slot) => slot == 5 ? "Other" : PriorityNames[4 - slot];

    private static string PriorityClass(FindingPriority priority) => SlotClass(SlotOf(priority));

    // ------------------------------------------------------------------------------------------------------------------ bars

    // A position along a bar, in hundredths of a percent of the longest bar: whole numbers only, so that every implementation rounds
    // the same way. Both counts are never negative and max is at least 1.
    internal static long Scale(long count, long max) => (count * 10000L + max / 2) / max;

    // The text of a position or a width as a percentage with two decimals, for example 12.05%. The argument is never negative.
    internal static string Pct(long hundredths) => Num(hundredths / 100) + "." + Pad(hundredths % 100) + "%";

    private static string Title(int slot, int count) => "<title>" + SlotName(slot) + ": " + Num(count) + "</title>";

    // counts: six numbers, one per slot. Returns the drawn slots and the boundaries between them.
    private static (List<int> Slots, List<long> Edges) Layout(int[] counts, long max)
    {
        var slots = new List<int>();
        var edges = new List<long> { 0 };
        long sum = 0;
        for (var slot = 0; slot < counts.Length; slot++)
        {
            if (counts[slot] > 0)
            {
                sum += counts[slot];
                slots.Add(slot);
                edges.Add(Scale(sum, max));
            }
        }

        return (slots, edges);
    }

    // One row of a bar chart: thin, square at the baseline, rounded at the data end, a 2px gap in the surface colour between segments.
    internal static string Bar(int[] counts, long max)
    {
        var (slots, edges) = Layout(counts, max);
        var n = slots.Count;
        var bar = new StringBuilder("<svg class=\"bar\" width=\"100%\" height=\"12\" aria-hidden=\"true\" focusable=\"false\">");
        if (n > 0)
        {
            var last = slots[n - 1];

            // The whole bar in the colour of the last segment, rounded: its end is the data end.
            bar.Append("<rect class=\"").Append(SlotClass(last)).Append("\" width=\"").Append(Pct(edges[n])).Append("\" height=\"12\" rx=\"4\">")
                .Append(Title(last, counts[last])).Append("</rect>");
            for (var k = 0; k < n - 1; k++)
            {
                bar.Append("<rect class=\"").Append(SlotClass(slots[k])).Append("\" x=\"").Append(Pct(edges[k])).Append("\" width=\"")
                    .Append(Pct(edges[k + 1] - edges[k])).Append("\" height=\"12\">").Append(Title(slots[k], counts[slots[k]])).Append("</rect>");
            }

            // The baseline end is square, and a count above zero always shows.
            bar.Append("<rect class=\"").Append(SlotClass(slots[0])).Append("\" width=\"4\" height=\"12\">").Append(Title(slots[0], counts[slots[0]])).Append("</rect>");
            for (var k = 1; k < n; k++)
            {
                bar.Append("<rect class=\"gap\" x=\"").Append(Pct(edges[k])).Append("\" width=\"2\" height=\"12\" transform=\"translate(-1)\" />");
            }
        }

        return bar.Append("</svg>").ToString();
    }

    // One whole split into its parts: a thin bar with round ends.
    internal static string Pill(int[] counts, long total)
    {
        var (slots, edges) = Layout(counts, total);
        var pill = new StringBuilder("<svg class=\"seg\" width=\"100%\" height=\"8\" aria-hidden=\"true\" focusable=\"false\">\n"
            + "<clipPath id=\"pill\"><rect width=\"100%\" height=\"8\" rx=\"4\" /></clipPath>\n<g clip-path=\"url(#pill)\">\n");
        for (var k = 0; k < slots.Count; k++)
        {
            pill.Append("<rect class=\"").Append(SlotClass(slots[k])).Append("\" x=\"").Append(Pct(edges[k])).Append("\" width=\"")
                .Append(Pct(edges[k + 1] - edges[k])).Append("\" height=\"8\">").Append(Title(slots[k], counts[slots[k]])).Append("</rect>\n");
        }

        for (var k = 1; k < slots.Count; k++)
        {
            pill.Append("<rect class=\"gap\" x=\"").Append(Pct(edges[k])).Append("\" width=\"2\" height=\"8\" transform=\"translate(-1)\" />\n");
        }

        return pill.Append("</g>\n</svg>\n").ToString();
    }

    // ------------------------------------------------------------------------------------------------------------------ facts

    private static int Sum(int[] counts)
    {
        var sum = 0;
        foreach (var count in counts)
        {
            sum += count;
        }

        return sum;
    }

    // A row of a chart: its head and one count per slot. In the row that Facts holds (Other) the head is plain text; Overview
    // makes a row of its own from it, whose head is markup that is already escaped, and only such rows reach Chart and Matrix.
    private sealed class Row(string head, int[] counts)
    {
        public string Head { get; } = head;

        public int[] Counts { get; } = counts;
    }

    // An algorithm of the chart of algorithms: its name as it is, and its counts.
    private sealed class Ranked(string name, int[] counts)
    {
        public string Name { get; } = name;

        public int[] Counts { get; } = counts;

        public int Total { get; } = Sum(counts);
    }

    // What the report says about the findings, read once.
    private sealed class Facts
    {
        public Facts(ScanReport report)
        {
            var result = report.Result;
            var algorithms = new Dictionary<string, int[]>(StringComparer.Ordinal);

            foreach (var finding in result.Findings)
            {
                var slot = SlotOf(finding.Priority);
                BySlot[slot]++;
                Exposure[finding.Exposure switch { ExposureType.Confidentiality => 0, ExposureType.Authentication => 1, ExposureType.Unknown => 2, _ => 3 }]++;
                Fixer[finding.Remediability switch { Remediability.CustomerControlled => 0, Remediability.ProviderControlled => 1, Remediability.Unknown => 2, _ => 3 }]++;

                var name = finding.Algorithm.Algorithm.Name ?? string.Empty;
                if (!algorithms.TryGetValue(name, out var byAlgorithm))
                {
                    byAlgorithm = NewCounts();
                    algorithms.Add(name, byAlgorithm);
                }

                byAlgorithm[slot]++;
            }

            var ranked = new List<Ranked>(algorithms.Count);
            foreach (var entry in algorithms)
            {
                ranked.Add(new Ranked(entry.Key, entry.Value));
            }

            ranked.Sort((a, b) => a.Total != b.Total ? b.Total.CompareTo(a.Total) : string.CompareOrdinal(a.Name, b.Name));
            var shown = ranked.Count > TopAlgorithmCount ? TopAlgorithmCount - 1 : TopAlgorithmCount;
            Top = ranked.GetRange(0, Math.Min(shown, ranked.Count));
            var rest = ranked.GetRange(Top.Count, ranked.Count - Top.Count);
            if (rest.Count > 0)
            {
                var counts = NewCounts();
                foreach (var r in rest)
                {
                    for (var slot = 0; slot < counts.Length; slot++)
                    {
                        counts[slot] += r.Counts[slot];
                    }
                }

                Other = new Row("Other (" + Plural(rest.Count, "algorithm", "algorithms") + ")", counts);
            }

            SafeAssets = ScanFacts.QuantumSafeAssets(result);
            FailedScopes = ScanFacts.FailedScopes(result);
            Incomplete = ScanFacts.IsIncomplete(result);
            foreach (var rule in FindingRules.All)
            {
                foreach (var finding in result.Findings)
                {
                    if (string.Equals(finding.RuleId, rule.Id, StringComparison.Ordinal))
                    {
                        Rules.Add(rule);
                        break;
                    }
                }
            }
        }

        // The findings per slot.
        public int[] BySlot { get; } = NewCounts();

        // Confidentiality, authentication, unknown (as the Markdown report lists them), any other value.
        public int[] Exposure { get; } = new int[4];

        // Customer, provider, unknown, any other value.
        public int[] Fixer { get; } = new int[4];

        // The algorithms of the chart, most findings first, and the row that sums the rest (null when there is none).
        public List<Ranked> Top { get; }

        public Row? Other { get; }

        // The assets that are quantum-safe, whether or not a finding is about them.
        public int SafeAssets { get; }

        public int FailedScopes { get; }

        public bool Incomplete { get; }

        // The rules that are explained: those of the catalog, in its order, that at least one finding comes from.
        public List<FindingRule> Rules { get; } = [];

        private static int[] NewCounts() => new int[6];
    }

    // ------------------------------------------------------------------------------------------------------------------ parts

    private static string BuildHead()
    {
        var policy = "default-src 'none'; style-src 'sha256-" + Hash(StyleText) + "'; script-src 'sha256-" + Hash(ScriptText)
            + "'; base-uri 'none'; form-action 'none'";
        return "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\" />\n"
            + "<meta http-equiv=\"Content-Security-Policy\" content=\"" + policy + "\" />\n"
            + "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />\n<meta name=\"color-scheme\" content=\"light dark\" />\n"
            + "<title>QDay report</title>\n<style>" + StyleText + "</style>\n</head>\n<body>\n<main>\n";
    }

    private static string Hash(string text) => Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    private static string Header(ScanReport report, Facts f)
    {
        var result = report.Result;
        var header = new StringBuilder("<header>\n<h1>QDay report</h1>\n");
        header.Append("<p class=\"meta\">Written by ").Append(Value(report.ToolName)).Append(' ').Append(Value(report.ToolVersion))
            .Append(". Scan finished ").Append(Moment(result.CompletedAt)).Append(" UTC. Status: <strong>").Append(Text(Label(result.Status)))
            .Append("</strong>.</p>\n");
        if (f.Incomplete)
        {
            var links = new List<string>();
            if (result.Skipped.Count > 0)
            {
                links.Add("<a href=\"#not-read\">Not read</a>");
            }

            if (result.UnresolvedTargets.Count > 0)
            {
                links.Add("<a href=\"#not-resolved\">Not resolved</a>");
            }

            if (f.FailedScopes > 0)
            {
                links.Add("<a href=\"#scopes\">Scopes</a>");
            }

            var parts = new List<string>();
            if (result.Skipped.Count > 0)
            {
                parts.Add(Plural(result.Skipped.Count, "resource", "resources") + " could not be read");
            }

            if (result.UnresolvedTargets.Count > 0)
            {
                parts.Add(Plural(result.UnresolvedTargets.Count, "target", "targets") + " could not be resolved");
            }

            if (f.FailedScopes > 0)
            {
                parts.Add(Plural(f.FailedScopes, "scope", "scopes") + " failed");
            }

            header.Append("<p class=\"note\"><strong>The scan is incomplete.</strong> ");
            if (parts.Count > 0)
            {
                header.Append(ListOf(parts)).Append(". ");
            }

            header.Append("What could not be read is not in the results.");
            if (links.Count > 0)
            {
                header.Append(" See ").Append(ListOf(links)).Append('.');
            }

            header.Append("</p>\n");
        }

        return header.Append("</header>\n").ToString();
    }

    private static IEnumerable<string> ExecutiveSummary(ScanReport report, Facts f)
    {
        var result = report.Result;
        var priorities = ScanFacts.PriorityCounts(result);
        var open = ScanFacts.NotSafeWithoutMilestone(result);
        var notSafe = result.Assets.Count - f.SafeAssets;

        var start = new StringBuilder("<section id=\"summary\" aria-labelledby=\"h-summary\">\n<h2 id=\"h-summary\">Executive summary</h2>\n<ul>\n");
        start.Append("<li>Scan: <strong>").Append(Text(Label(result.Status))).Append("</strong>. ")
            .Append(f.Incomplete
                ? Text(Plural(result.Skipped.Count, "resource", "resources") + " and " + Plural(result.UnresolvedTargets.Count, "target", "targets") + " could not be read, so what they hold is not counted below.")
                : "Everything that was asked for was read.")
            .Append("</li>\n");
        start.Append("<li>Assets examined: ").Append(Num(result.Assets.Count)).Append(". Quantum-safe: ").Append(Num(f.SafeAssets)).Append(". Not quantum-safe: ")
            .Append(Num(notSafe)).Append(".</li>\n");
        start.Append("<li>Migrate first, findings by priority: ").Append(Num(priorities[0])).Append(" critical, ").Append(Num(priorities[1])).Append(" high, ")
            .Append(Num(priorities[2])).Append(" medium, ").Append(Num(priorities[3])).Append(" low, ").Append(Num(priorities[4])).Append(" informational.</li>\n");
        start.Append("</ul>\n<h3>Dated milestones</h3>\n<p class=\"lead\">").Append(Text(ReportText.MilestoneIntro)).Append("</p>\n");
        start.Append("<div class=\"panel wide\">\n<table class=\"grid c4\">\n<thead><tr><th scope=\"col\">Date</th><th scope=\"col\">Milestone</th><th scope=\"col\">Applies to</th><th scope=\"col\" class=\"n\">Assets</th></tr></thead>\n<tbody>\n");
        yield return start.ToString();

        foreach (var tally in ScanFacts.MilestoneTally(result))
        {
            var milestone = tally.Milestone;
            yield return "<tr><td>" + Text(ReportText.MilestoneDay(milestone)) + "</td><td>" + Text(milestone.Title) + "</td><td>" + Text(milestone.Scope)
                + "</td><td class=\"n\">" + Num(tally.Assets) + "</td></tr>\n";
        }

        var end = new StringBuilder("</tbody>\n</table>\n</div>\n");
        end.Append("<p class=\"prose\">Assets that are not quantum-safe and have no dated milestone: ").Append(Num(open))
            .Append(open == 0 ? "." : ". These use an algorithm that QDay does not recognise, a weakened one or a hybrid. They still need a person to look at them.").Append("</p>\n");
        end.Append("<p class=\"prose\">").Append(Text(ReportText.MilestoneCaveat)).Append("</p>\n");
        end.Append("<p class=\"prose\">Sources, checked ").Append(Text(ReportText.MilestoneAsOf())).Append(":</p>\n<ul>\n");
        foreach (var source in MilestoneCatalog.Sources)
        {
            end.Append("<li>").Append(Text(source.Name)).Append(": <span class=\"id\">").Append(Text(source.Url)).Append("</span></li>\n");
        }

        yield return end.Append("</ul>\n</section>\n").ToString();
    }

    private static string Tile(string name, string value, string? note = null) =>
        "<div class=\"tile\"><dt>" + name + "</dt><dd class=\"tv\">" + value + "</dd>" + (note is null ? string.Empty : "<dd>" + note + "</dd>") + "</div>\n";

    private static string Tiles(ScanReport report, Facts f)
    {
        var result = report.Result;
        var notSafe = result.Assets.Count - f.SafeAssets;
        return "<dl class=\"tiles\">\n"
            + Tile("Quantum-safe assets", Num(f.SafeAssets) + " of " + Num(result.Assets.Count), notSafe > 0 ? Num(notSafe) + " not quantum-safe" : null)
            + Tile("Findings", Num(result.Findings.Count))
            + Tile("Critical and high", Num(f.BySlot[0] + f.BySlot[1]))
            + Tile("Scopes scanned", Num(ScanFacts.DistinctScopes(result)))
            + Tile(
                "Not read",
                Num((long)result.Skipped.Count + result.UnresolvedTargets.Count),
                Plural(result.Skipped.Count, "resource", "resources") + ", " + Plural(result.UnresolvedTargets.Count, "target", "targets"))
            + "</dl>\n";
    }

    private static string Matrix(string firstColumn, List<Row> rows, Facts f)
    {
        var slotCount = f.BySlot[5] > 0 ? 6 : 5;
        var matrix = new StringBuilder("<details><summary>Show as table</summary>\n<div>\n<table class=\"grid\">\n<thead><tr><th scope=\"col\">")
            .Append(firstColumn).Append("</th>");
        for (var slot = 0; slot < slotCount; slot++)
        {
            matrix.Append("<th scope=\"col\" class=\"n\">").Append(SlotName(slot)).Append("</th>");
        }

        matrix.Append("<th scope=\"col\" class=\"n\">Total</th></tr></thead>\n<tbody>\n");
        foreach (var row in rows)
        {
            matrix.Append("<tr><th scope=\"row\">").Append(row.Head).Append("</th>");
            for (var slot = 0; slot < slotCount; slot++)
            {
                matrix.Append("<td class=\"n\">").Append(Num(row.Counts[slot])).Append("</td>");
            }

            matrix.Append("<td class=\"n\">").Append(Num(Sum(row.Counts))).Append("</td></tr>\n");
        }

        return matrix.Append("</tbody>\n</table>\n</div>\n</details>\n").ToString();
    }

    private static string Chart(string caption, string firstColumn, List<Row> rows, Facts f)
    {
        var max = 1;
        foreach (var row in rows)
        {
            max = Math.Max(max, Sum(row.Counts));
        }

        var chart = new StringBuilder("<figure class=\"card\">\n<figcaption>").Append(caption).Append("</figcaption>\n<ul class=\"rows\">\n");
        foreach (var row in rows)
        {
            chart.Append("<li><span class=\"rl\">").Append(row.Head).Append("</span><span class=\"rv\">").Append(Num(Sum(row.Counts))).Append("</span>")
                .Append(Bar(row.Counts, max)).Append("</li>\n");
        }

        chart.Append("</ul>\n");
        return chart.Append(Matrix(firstColumn, rows, f)).Append("</figure>\n").ToString();
    }

    private static string Group(string name, string[] labels, int[] counts)
    {
        var group = new StringBuilder("<tr class=\"g\"><th scope=\"rowgroup\" colspan=\"2\">").Append(name).Append("</th></tr>\n");
        for (var i = 0; i < labels.Length; i++)
        {
            group.Append("<tr><th scope=\"row\">").Append(labels[i]).Append("</th><td class=\"n\">").Append(Num(counts[i])).Append("</td></tr>\n");
        }

        if (counts[3] > 0)
        {
            group.Append("<tr><th scope=\"row\">Other</th><td class=\"n\">").Append(Num(counts[3])).Append("</td></tr>\n");
        }

        return group.ToString();
    }

    private static IEnumerable<string> Overview(ScanReport report, Facts f)
    {
        var result = report.Result;
        var total = result.Findings.Count;
        var priority = new StringBuilder("<section aria-labelledby=\"h-overview\">\n<h2 id=\"h-overview\">Overview</h2>\n"
            + "<p class=\"lead\">In every chart the colour shows the priority of the findings.</p>\n<div class=\"cards\">\n");

        priority.Append("<figure class=\"card\">\n<figcaption>Findings by priority</figcaption>\n").Append(Pill(f.BySlot, total)).Append("<table class=\"split\">\n<tbody>\n");
        for (var slot = 0; slot < 6; slot++)
        {
            if (slot < 5 || f.BySlot[5] > 0)
            {
                priority.Append("<tr><th scope=\"row\"><span class=\"sw ").Append(SlotClass(slot)).Append("\"></span>").Append(SlotName(slot))
                    .Append("</th><td class=\"n\">").Append(Num(f.BySlot[slot])).Append("</td></tr>\n");
            }
        }

        priority.Append(Group("Exposure", ["Confidentiality", "Authentication", "Unknown"], f.Exposure));
        priority.Append(Group("Who can fix it", ["Customer-controlled", "Provider-controlled", "Unknown"], f.Fixer));
        priority.Append("</tbody>\n</table>\n</figure>\n");
        yield return priority.ToString();

        var algorithmRows = new List<Row>(f.Top.Count + 1);
        foreach (var ranked in f.Top)
        {
            algorithmRows.Add(new Row(Value(ranked.Name), ranked.Counts));
        }

        if (f.Other is not null)
        {
            algorithmRows.Add(new Row(Text(f.Other.Head), f.Other.Counts));
        }

        yield return Chart("Findings by algorithm", "Algorithm", algorithmRows, f) + "</div>\n</section>\n";
    }

    private static string Option(string value, string text) => "<option value=\"" + value + "\">" + text + "</option>";

    private static IEnumerable<string> Findings(ScanReport report, Facts f)
    {
        var result = report.Result;
        var total = result.Findings.Count;
        var start = new StringBuilder("<section aria-labelledby=\"h-findings\">\n<h2 id=\"h-findings\">Findings</h2>\n<p class=\"lead\">")
            .Append(total == 1 ? "1 finding." : Num(total) + " findings, highest-ranked first.")
            .Append(" The line under each finding names its resource: open it to see how the score was built.</p>\n");

        start.Append("<div id=\"filters\" class=\"filters\" hidden=\"hidden\">\n"
            + "<label><span class=\"lb\">Search</span> <input id=\"f-text\" type=\"search\" autocomplete=\"off\" spellcheck=\"false\" /></label>\n"
            + "<fieldset><legend>Priority</legend>\n");
        for (var priority = 4; priority >= 0; priority--)
        {
            start.Append("<label><input type=\"checkbox\" value=\"").Append(Num(priority)).Append("\" checked=\"checked\" /><span class=\"sw p")
                .Append(Num(priority)).Append("\"></span>").Append(PriorityNames[priority]).Append("</label>\n");
        }

        start.Append("</fieldset>\n")
            .Append("<label><span class=\"lb\">Exposure</span> <select id=\"f-exposure\">").Append(Option(string.Empty, "All")).Append(Option("2", "Confidentiality"))
            .Append(Option("1", "Authentication")).Append(Option("0", "Unknown")).Append("</select></label>\n")
            .Append("<label><span class=\"lb\">Who can fix it</span> <select id=\"f-fixer\">").Append(Option(string.Empty, "All")).Append(Option("1", "Customer-controlled"))
            .Append(Option("2", "Provider-controlled")).Append(Option("0", "Unknown")).Append("</select></label>\n")
            .Append("<button type=\"button\" id=\"f-clear\">Clear filters</button>\n<button type=\"button\" id=\"f-open\">Open all</button>\n<button type=\"button\" id=\"f-close\">Close all</button>\n")
            .Append("<output id=\"f-count\" aria-live=\"polite\"></output>\n</div>\n");

        start.Append("<div class=\"panel\">\n<table id=\"findings\" class=\"grid\">\n<thead><tr>"
            + "<th scope=\"col\" class=\"n\" data-sort=\"n\">#</th><th scope=\"col\" data-sort=\"p\" data-first=\"d\">Priority</th><th scope=\"col\" class=\"n\" data-sort=\"n\" data-first=\"d\">Score</th>"
            + "<th scope=\"col\" data-sort=\"t\">Rule</th><th scope=\"col\" data-sort=\"t\">Asset</th><th scope=\"col\" data-sort=\"t\">Algorithm</th><th scope=\"col\" data-sort=\"t\">Exposure</th></tr></thead>\n");
        yield return start.ToString();

        for (var index = 0; index < total; index++)
        {
            yield return FindingRow(report, result.Findings[index], index);
        }

        yield return "</table>\n</div>\n<p id=\"none\" hidden=\"hidden\">No finding matches the filters.</p>\n</section>\n";
    }

    // One finding: its whole tbody, the row of the table and the details under it.
    private static string FindingRow(ScanReport report, Finding finding, int index)
    {
        var asset = report.FindAsset(finding.AssetId);
        var certificate = asset?.Certificate;
        var rule = FindingRules.Find(finding.RuleId);
        var row = new StringBuilder();
        row.Append("<tbody data-p=\"").Append(Num((int)finding.Priority)).Append("\" data-e=\"").Append(Num((int)finding.Exposure)).Append("\" data-r=\"")
            .Append(Num((int)finding.Remediability)).Append("\">\n")
            .Append("<tr><td class=\"n\">").Append(Num(index + 1)).Append("</td><td><span class=\"sw ").Append(PriorityClass(finding.Priority)).Append("\"></span>")
            .Append(Text(ReportText.EnumText(finding.Priority))).Append("</td>")
            .Append("<td class=\"n\">").Append(Num(finding.Score)).Append("</td><td class=\"id\">").Append(Value(finding.RuleId)).Append("</td><td>")
            .Append(asset is null ? "-" : Value(asset.Name)).Append("</td>")
            .Append("<td>").Append(Value(finding.Algorithm.Algorithm.Name)).Append("</td><td>").Append(Text(Label(finding.Exposure))).Append("</td></tr>\n")
            .Append("<tr class=\"more\"><td></td><td colspan=\"6\"><details><summary><span class=\"vh\">Resource </span>")
            .Append(Value(asset is null ? finding.AssetId : string.IsNullOrEmpty(asset.Location.ResourceId) ? asset.Id : asset.Location.ResourceId)).Append("</summary>\n")
            .Append("<div class=\"detail\">\n")
            .Append("<p class=\"ft\">").Append(Value(finding.Title)).Append("</p>\n");
        if (!string.IsNullOrEmpty(finding.Description))
        {
            row.Append("<p>").Append(Value(finding.Description)).Append("</p>\n");
        }

        row.Append("<dl class=\"kv\">\n")
            .Append("<div><dt>Algorithm</dt><dd>").Append(Value(finding.Algorithm.Algorithm.Name)).Append("</dd></div>\n")
            .Append("<div><dt>Used as</dt><dd>").Append(Text(Label(finding.Algorithm.Role))).Append("</dd></div>\n")
            .Append("<div><dt>Quantum safety</dt><dd>").Append(Text(Label(finding.Safety))).Append("</dd></div>\n")
            .Append("<div><dt>Who can fix it</dt><dd>").Append(Text(Label(finding.Remediability))).Append("</dd></div>\n");
        if (asset is not null)
        {
            row.Append("<div><dt>Resource type</dt><dd>").Append(Value(asset.Location.ResourceType)).Append("</dd></div>\n");
        }

        if (certificate is not null)
        {
            row.Append("<div><dt>Subject</dt><dd>").Append(Value(certificate.Subject)).Append("</dd></div>\n")
                .Append("<div><dt>Issuer</dt><dd>").Append(Value(certificate.Issuer)).Append("</dd></div>\n")
                .Append("<div><dt>Valid</dt><dd>").Append(Day(certificate.NotBefore)).Append(" to ").Append(Day(certificate.NotAfter))
                .Append(certificate.IsCertificateAuthority ? ", certificate authority" : string.Empty).Append("</dd></div>\n")
                .Append("<div><dt>SHA-256 thumbprint</dt><dd class=\"id\">").Append(Value(certificate.Sha256Thumbprint)).Append("</dd></div>\n");
        }

        row.Append("</dl>\n");
        if (finding.Factors.Count > 0)
        {
            row.Append("<table class=\"grid c3\">\n<thead><tr><th scope=\"col\" class=\"n\">Points</th><th scope=\"col\">Factor</th><th scope=\"col\">Why</th></tr></thead>\n<tbody>\n");
            foreach (var factor in finding.Factors)
            {
                row.Append("<tr><td class=\"n\">").Append(Num(factor.Points)).Append("</td><td>").Append(Value(factor.Name)).Append("</td><td>")
                    .Append(Value(factor.Reason)).Append("</td></tr>\n");
            }

            row.Append("</tbody>\n</table>\n");
        }

        if (rule is not null)
        {
            row.Append("<p>What to do: see <a href=\"#rule-").Append(rule.Id).Append("\">").Append(Text(rule.Title)).Append("</a>.</p>\n");
        }

        return row.Append("</div>\n</details></td></tr>\n</tbody>\n").ToString();
    }

    // The start of a table of the second kind: a section with a heading, an introduction and the head of the table. A column that
    // ends in '#' holds numbers.
    private static string PlainTableStart(string id, string heading, string? intro, string[] columns)
    {
        var table = new StringBuilder("<section id=\"").Append(id).Append("\" aria-labelledby=\"h-").Append(id).Append("\">\n<h2 id=\"h-").Append(id).Append("\">")
            .Append(heading).Append("</h2>\n");
        if (intro is not null)
        {
            table.Append("<p class=\"lead\">").Append(intro).Append("</p>\n");
        }

        table.Append("<div class=\"panel wide\">\n<table class=\"grid c").Append(Num(columns.Length)).Append("\">\n<thead><tr>");
        foreach (var column in columns)
        {
            table.Append("<th scope=\"col\"").Append(IsNumeric(column) ? " class=\"n\"" : string.Empty).Append('>')
                .Append(IsNumeric(column) ? column[..^1] : column).Append("</th>");
        }

        return table.Append("</tr></thead>\n<tbody>\n").ToString();
    }

    private static bool IsNumeric(string column) => column.EndsWith('#');

    private static string PlainTableRow(string[] columns, string[] cells)
    {
        var row = new StringBuilder("<tr>");
        for (var i = 0; i < cells.Length; i++)
        {
            row.Append("<td").Append(IsNumeric(columns[i]) ? " class=\"n\"" : string.Empty).Append('>').Append(cells[i]).Append("</td>");
        }

        return row.Append("</tr>\n").ToString();
    }

    private const string PlainTableEnd = "</tbody>\n</table>\n</div>\n</section>\n";

    private static IEnumerable<string> NotRead(ScanReport report)
    {
        string[] columns = ["Reason", "Error code", "Resource type", "Resource"];
        var skipped = report.Result.Skipped;
        if (skipped.Count == 0)
        {
            yield break;
        }

        yield return PlainTableStart("not-read", "Not read", "These resources could not be read. What they hold is not in the results.", columns);
        foreach (var s in skipped)
        {
            yield return PlainTableRow(columns, [Text(Label(s.Reason)), Value(s.ErrorCode), Value(s.ResourceType), Value(s.ResourceId)]);
        }

        yield return PlainTableEnd;
    }

    private static IEnumerable<string> NotResolved(ScanReport report)
    {
        string[] columns = ["Reason", "Error code", "Kind", "Target"];
        var unresolved = report.Result.UnresolvedTargets;
        if (unresolved.Count == 0)
        {
            yield break;
        }

        yield return PlainTableStart("not-resolved", "Not resolved", "These targets of the scan could not be resolved, so nothing under them was read.", columns);
        foreach (var u in unresolved)
        {
            yield return PlainTableRow(columns, [Text(Label(u.Reason)), Value(u.ErrorCode), Value(u.Kind), Value(u.Id)]);
        }

        yield return PlainTableEnd;
    }

    private static IEnumerable<string> Scopes(ScanReport report)
    {
        var outcomes = report.Result.Scopes;
        if (outcomes.Count == 0)
        {
            yield break;
        }

        // The error code has a column only when an outcome has one: most scans have none.
        var withCodes = false;
        foreach (var o in outcomes)
        {
            if (!string.IsNullOrEmpty(o.ErrorCode))
            {
                withCodes = true;
                break;
            }
        }

        string[] columns = withCodes
            ? ["Scope", "Kind", "Analyzer", "Status", "Error code", "Examined#", "Skipped#", "Assets#"]
            : ["Scope", "Kind", "Analyzer", "Status", "Examined#", "Skipped#", "Assets#"];
        yield return PlainTableStart("scopes", "Scopes", null, columns);
        foreach (var o in outcomes)
        {
            var name = Value(string.IsNullOrWhiteSpace(o.Scope.DisplayName) ? o.Scope.Id : o.Scope.DisplayName);
            string[] cells = withCodes
                ? [name, Value(o.Scope.Kind), Value(o.AnalyzerId), Text(Label(o.Status)), Value(o.ErrorCode), Num(o.ResourcesExamined), Num(o.ResourcesSkipped), Num(o.AssetsFound)]
                : [name, Value(o.Scope.Kind), Value(o.AnalyzerId), Text(Label(o.Status)), Num(o.ResourcesExamined), Num(o.ResourcesSkipped), Num(o.AssetsFound)];
            yield return PlainTableRow(columns, cells);
        }

        yield return PlainTableEnd;
    }

    private static string Rules(Facts f)
    {
        if (f.Rules.Count == 0)
        {
            return string.Empty;
        }

        var rules = new StringBuilder("<section aria-labelledby=\"h-rules\">\n<h2 id=\"h-rules\">What the findings mean</h2>\n<div class=\"rules\">\n");
        foreach (var rule in f.Rules)
        {
            rules.Append("<div class=\"rule\" id=\"rule-").Append(rule.Id).Append("\">\n<h3>").Append(Text(rule.Title)).Append(" <span class=\"id\">").Append(rule.Id)
                .Append("</span></h3>\n<p>").Append(Text(rule.Description)).Append("</p>\n<p><strong>What to do.</strong> ").Append(Text(rule.Guidance)).Append("</p>\n</div>\n");
        }

        return rules.Append("</div>\n</section>\n").ToString();
    }

    private static string HowToRead(ScanReport report)
    {
        var w = report.Result.Weights;
        return "<section aria-labelledby=\"h-read\">\n<h2 id=\"h-read\">How to read this report</h2>\n"
            + "<p class=\"prose\">QDay reads the configuration of cloud resources. It does not see which protocols are negotiated at run time or what cryptography an application uses in its own code. A report without findings does not mean an estate without quantum-vulnerable cryptography.</p>\n"
            + "<p class=\"prose\">A finding&#39;s score is the sum of its factors, kept between 0 and 100. This scan used these points:</p>\n"
            + "<div class=\"panel\">\n<table class=\"grid c2\">\n<thead><tr><th scope=\"col\">Factor</th><th scope=\"col\" class=\"n\">Points</th></tr></thead>\n<tbody>\n"
            + WeightRow("Quantum-vulnerable algorithm", w.VulnerableAlgorithm) + WeightRow("Unrecognised algorithm", w.UnknownAlgorithm)
            + WeightRow("Weakened algorithm", w.WeakenedAlgorithm) + WeightRow("Hybrid algorithm", w.TransitionalAlgorithm)
            + WeightRow("Confidentiality exposure", w.ConfidentialityExposure) + WeightRow("Authentication exposure", w.AuthenticationExposure)
            + WeightRow("Certificate authority", w.CertificateAuthority) + WeightRow("Valid beyond " + Num(w.HorizonYear), w.ValidBeyondHorizon)
            + WeightRow("Expired", w.Expired)
            + "</tbody>\n</table>\n</div>\n"
            + "<p class=\"prose\">Priorities start at these scores: critical " + Num(w.CriticalThreshold) + ", high " + Num(w.HighThreshold) + ", medium "
            + Num(w.MediumThreshold) + ", low " + Num(w.LowThreshold) + ".</p>\n"
            + "</section>\n";
    }

    private static string WeightRow(string name, int points) => "<tr><td>" + name + "</td><td class=\"n\">" + Num(points) + "</td></tr>\n";

    // Hands text to the stream writer in pieces of at most one buffer. The token is looked at before every piece and passed to every
    // write, so that nothing more reaches the stream once a cancellation is noticed, however long one part is.
    private sealed class PartWriter(StreamWriter writer, CancellationToken cancellationToken)
    {
        public async Task WriteAsync(string part)
        {
            for (var start = 0; start < part.Length; start += ReportText.BufferChars)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var length = Math.Min(ReportText.BufferChars, part.Length - start);
                await writer.WriteAsync(part.AsMemory(start, length), cancellationToken).ConfigureAwait(false);
            }
        }

        public Task FlushAsync() => writer.FlushAsync(cancellationToken);
    }
}

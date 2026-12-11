// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Text.RegularExpressions;

using QDay.Core.Algorithms;
using QDay.Core.Model;
using QDay.Core.Scoring;

using static QDay.Reporting.Tests.CsvTestSupport;
using static QDay.Reporting.Tests.HtmlTestSupport;

namespace QDay.Reporting.Tests;

/// <summary>
/// The overview of the HTML report: the split of the findings by priority, the pill and the bars, the chart of algorithms and the
/// table view of each chart. The expected pieces of markup are what the reference generator writes for the same report.
/// </summary>
public partial class HtmlChartTests
{
    private const string Algorithms = "Findings by algorithm";

    // The same bar as the reference draws: one row of the chart below with counts of the priorities of the slots Critical to Other.
    private const string BarOfOne = "<svg class=\"bar\" width=\"100%\" height=\"12\" aria-hidden=\"true\" focusable=\"false\"><rect class=\"p3\" width=\"100.00%\" height=\"12\" rx=\"4\"><title>High: 3</title></rect><rect class=\"p3\" width=\"4\" height=\"12\"><title>High: 3</title></rect></svg>";

    private const string BarOfTwo = "<svg class=\"bar\" width=\"100%\" height=\"12\" aria-hidden=\"true\" focusable=\"false\"><rect class=\"p1\" width=\"100.00%\" height=\"12\" rx=\"4\"><title>Low: 2</title></rect><rect class=\"p4\" x=\"0.00%\" width=\"33.33%\" height=\"12\"><title>Critical: 1</title></rect><rect class=\"p4\" width=\"4\" height=\"12\"><title>Critical: 1</title></rect><rect class=\"gap\" x=\"33.33%\" width=\"2\" height=\"12\" transform=\"translate(-1)\" /></svg>";

    private const string BarOfFive = "<svg class=\"bar\" width=\"100%\" height=\"12\" aria-hidden=\"true\" focusable=\"false\"><rect class=\"p0\" width=\"100.00%\" height=\"12\" rx=\"4\"><title>Info: 5</title></rect><rect class=\"p4\" x=\"0.00%\" width=\"6.67%\" height=\"12\"><title>Critical: 1</title></rect><rect class=\"p3\" x=\"6.67%\" width=\"13.33%\" height=\"12\"><title>High: 2</title></rect><rect class=\"p2\" x=\"20.00%\" width=\"20.00%\" height=\"12\"><title>Medium: 3</title></rect><rect class=\"p1\" x=\"40.00%\" width=\"26.67%\" height=\"12\"><title>Low: 4</title></rect><rect class=\"p4\" width=\"4\" height=\"12\"><title>Critical: 1</title></rect><rect class=\"gap\" x=\"6.67%\" width=\"2\" height=\"12\" transform=\"translate(-1)\" /><rect class=\"gap\" x=\"20.00%\" width=\"2\" height=\"12\" transform=\"translate(-1)\" /><rect class=\"gap\" x=\"40.00%\" width=\"2\" height=\"12\" transform=\"translate(-1)\" /><rect class=\"gap\" x=\"66.67%\" width=\"2\" height=\"12\" transform=\"translate(-1)\" /></svg>";

    private const string BarOfOther = "<svg class=\"bar\" width=\"100%\" height=\"12\" aria-hidden=\"true\" focusable=\"false\"><rect class=\"px\" width=\"100.00%\" height=\"12\" rx=\"4\"><title>Other: 2</title></rect><rect class=\"p2\" x=\"0.00%\" width=\"33.33%\" height=\"12\"><title>Medium: 1</title></rect><rect class=\"p2\" width=\"4\" height=\"12\"><title>Medium: 1</title></rect><rect class=\"gap\" x=\"33.33%\" width=\"2\" height=\"12\" transform=\"translate(-1)\" /></svg>";

    private const string BarOfNothing = "<svg class=\"bar\" width=\"100%\" height=\"12\" aria-hidden=\"true\" focusable=\"false\"></svg>";

    private const string PillStart = "<svg class=\"seg\" width=\"100%\" height=\"8\" aria-hidden=\"true\" focusable=\"false\">\n<clipPath id=\"pill\"><rect width=\"100%\" height=\"8\" rx=\"4\" /></clipPath>\n<g clip-path=\"url(#pill)\">\n";

    private const string PillEnd = "</g>\n</svg>\n";

    private const string PillOfOne = PillStart + "<rect class=\"p3\" x=\"0.00%\" width=\"100.00%\" height=\"8\"><title>High: 3</title></rect>\n" + PillEnd;

    private const string PillOfTwo = PillStart
        + "<rect class=\"p4\" x=\"0.00%\" width=\"33.33%\" height=\"8\"><title>Critical: 1</title></rect>\n"
        + "<rect class=\"p1\" x=\"33.33%\" width=\"66.67%\" height=\"8\"><title>Low: 2</title></rect>\n"
        + "<rect class=\"gap\" x=\"33.33%\" width=\"2\" height=\"8\" transform=\"translate(-1)\" />\n"
        + PillEnd;

    private const string PillOfFive = PillStart
        + "<rect class=\"p4\" x=\"0.00%\" width=\"6.67%\" height=\"8\"><title>Critical: 1</title></rect>\n"
        + "<rect class=\"p3\" x=\"6.67%\" width=\"13.33%\" height=\"8\"><title>High: 2</title></rect>\n"
        + "<rect class=\"p2\" x=\"20.00%\" width=\"20.00%\" height=\"8\"><title>Medium: 3</title></rect>\n"
        + "<rect class=\"p1\" x=\"40.00%\" width=\"26.67%\" height=\"8\"><title>Low: 4</title></rect>\n"
        + "<rect class=\"p0\" x=\"66.67%\" width=\"33.33%\" height=\"8\"><title>Info: 5</title></rect>\n"
        + "<rect class=\"gap\" x=\"6.67%\" width=\"2\" height=\"8\" transform=\"translate(-1)\" />\n"
        + "<rect class=\"gap\" x=\"20.00%\" width=\"2\" height=\"8\" transform=\"translate(-1)\" />\n"
        + "<rect class=\"gap\" x=\"40.00%\" width=\"2\" height=\"8\" transform=\"translate(-1)\" />\n"
        + "<rect class=\"gap\" x=\"66.67%\" width=\"2\" height=\"8\" transform=\"translate(-1)\" />\n"
        + PillEnd;

    private const string PillOfOther = PillStart
        + "<rect class=\"p2\" x=\"0.00%\" width=\"33.33%\" height=\"8\"><title>Medium: 1</title></rect>\n"
        + "<rect class=\"px\" x=\"33.33%\" width=\"66.67%\" height=\"8\"><title>Other: 2</title></rect>\n"
        + "<rect class=\"gap\" x=\"33.33%\" width=\"2\" height=\"8\" transform=\"translate(-1)\" />\n"
        + PillEnd;

    private static Task<string> DocAsync(ScanResult result) => WriteHtmlAsync(Report(result));

    private static void AssertContains(string document, string expected) => Assert.Contains(expected, document, StringComparison.Ordinal);

    private static CryptoAlgorithm Alg(string? name) => CycloneDxTestSupport.Make(name, AlgorithmFamily.Rsa);

    private static Finding Of(string? algorithm, FindingPriority priority = FindingPriority.High, string assetId = "a") =>
        Finding(assetId) with { Priority = priority, Algorithm = new AlgorithmUse { Algorithm = Alg(algorithm), Role = AlgorithmRole.PublicKey } };

    // One finding of the default algorithm for every priority in the list, all about the asset "a".
    private static ScanResult WithPriorities(params int[] priorities) =>
        Result([Asset("a", "cert", Certificate())], [.. priorities.Select(p => Finding("a") with { Priority = (FindingPriority)p })]);

    [GeneratedRegex("<li><span class=\"rl\">(.*?)</span><span class=\"rv\">(-?[0-9]+)</span>", RegexOptions.CultureInvariant)]
    private static partial Regex Row();

    // The figure with the caption: from its figcaption to its end tag.
    private static string Figure(string document, string caption) => Between(document, "<figcaption>" + caption + "</figcaption>", "</figure>\n");

    // The heads of the rows of a chart and their totals, "head=total".
    private static string[] Rows(string figure) => [.. Row().Matches(figure).Select(m => m.Groups[1].Value + "=" + m.Groups[2].Value)];

    // ------------------------------------------------------------------------------------------------------ the split by priority

    [Fact]
    public async Task The_split_by_priority_has_five_rows_and_the_groups_exposure_and_who_can_fix_it()
    {
        var document = await DocAsync(WithPriorities(2, 2, 3));

        AssertContains(document, Lines(
            "<table class=\"split\">",
            "<tbody>",
            "<tr><th scope=\"row\"><span class=\"sw p4\"></span>Critical</th><td class=\"n\">0</td></tr>",
            "<tr><th scope=\"row\"><span class=\"sw p3\"></span>High</th><td class=\"n\">1</td></tr>",
            "<tr><th scope=\"row\"><span class=\"sw p2\"></span>Medium</th><td class=\"n\">2</td></tr>",
            "<tr><th scope=\"row\"><span class=\"sw p1\"></span>Low</th><td class=\"n\">0</td></tr>",
            "<tr><th scope=\"row\"><span class=\"sw p0\"></span>Info</th><td class=\"n\">0</td></tr>",
            "<tr class=\"g\"><th scope=\"rowgroup\" colspan=\"2\">Exposure</th></tr>",
            "<tr><th scope=\"row\">Confidentiality</th><td class=\"n\">0</td></tr>",
            "<tr><th scope=\"row\">Authentication</th><td class=\"n\">3</td></tr>",
            "<tr><th scope=\"row\">Unknown</th><td class=\"n\">0</td></tr>",
            "<tr class=\"g\"><th scope=\"rowgroup\" colspan=\"2\">Who can fix it</th></tr>",
            "<tr><th scope=\"row\">Customer-controlled</th><td class=\"n\">3</td></tr>",
            "<tr><th scope=\"row\">Provider-controlled</th><td class=\"n\">0</td></tr>",
            "<tr><th scope=\"row\">Unknown</th><td class=\"n\">0</td></tr>",
            "</tbody>",
            "</table>"));
    }

    [Fact]
    public async Task The_row_other_of_the_split_is_there_only_with_a_priority_outside_the_enum()
    {
        var without = await DocAsync(WithPriorities(2, 3));
        var with = await DocAsync(WithPriorities(2, 77, int.MinValue));

        Assert.DoesNotContain("<span class=\"sw px\"></span>Other", without, StringComparison.Ordinal);
        AssertContains(with, "<tr><th scope=\"row\"><span class=\"sw p0\"></span>Info</th><td class=\"n\">0</td></tr>\n<tr><th scope=\"row\"><span class=\"sw px\"></span>Other</th><td class=\"n\">2</td></tr>\n<tr class=\"g\">");
    }

    [Fact]
    public async Task The_groups_have_the_row_other_only_with_a_value_outside_the_enum()
    {
        var plain = await DocAsync(WithPriorities(2));
        var result = WithPriorities(2, 2, 2);
        var outside = result with
        {
            Findings =
            [
                result.Findings[0] with { Exposure = (ExposureType)5, Remediability = Remediability.Unknown },
                result.Findings[1] with { Exposure = (ExposureType)(-1), Remediability = (Remediability)7 },
                result.Findings[2] with { Exposure = ExposureType.Unknown, Remediability = (Remediability)(-2) },
            ],
        };

        var document = await DocAsync(outside);

        Assert.DoesNotContain("<tr><th scope=\"row\">Other</th>", plain, StringComparison.Ordinal);
        AssertContains(document, Lines(
            "<tr class=\"g\"><th scope=\"rowgroup\" colspan=\"2\">Exposure</th></tr>",
            "<tr><th scope=\"row\">Confidentiality</th><td class=\"n\">0</td></tr>",
            "<tr><th scope=\"row\">Authentication</th><td class=\"n\">0</td></tr>",
            "<tr><th scope=\"row\">Unknown</th><td class=\"n\">1</td></tr>",
            "<tr><th scope=\"row\">Other</th><td class=\"n\">2</td></tr>",
            "<tr class=\"g\"><th scope=\"rowgroup\" colspan=\"2\">Who can fix it</th></tr>",
            "<tr><th scope=\"row\">Customer-controlled</th><td class=\"n\">0</td></tr>",
            "<tr><th scope=\"row\">Provider-controlled</th><td class=\"n\">0</td></tr>",
            "<tr><th scope=\"row\">Unknown</th><td class=\"n\">1</td></tr>",
            "<tr><th scope=\"row\">Other</th><td class=\"n\">2</td></tr>"));
    }

    // ------------------------------------------------------------------------------------------------------ the pill and the bars

    [Theory]
    [InlineData(new[] { 3, 3, 3 }, PillOfOne, BarOfOne)]
    [InlineData(new[] { 4, 1, 1 }, PillOfTwo, BarOfTwo)]
    [InlineData(new[] { 4, 3, 3, 2, 2, 2, 1, 1, 1, 1, 0, 0, 0, 0, 0 }, PillOfFive, BarOfFive)]
    [InlineData(new[] { 2, 77, 77 }, PillOfOther, BarOfOther)]
    public async Task The_pill_and_the_bar_of_a_report_are_the_svg_of_the_reference(int[] priorities, string pill, string bar)
    {
        var document = await DocAsync(WithPriorities(priorities));

        AssertContains(document, "<figcaption>Findings by priority</figcaption>\n" + pill + "<table class=\"split\">");
        AssertContains(document, "<li><span class=\"rl\"><bdi>RSA-2048</bdi></span><span class=\"rv\">" + priorities.Length + "</span>" + bar + "</li>\n");
    }

    [Theory]
    [InlineData(new[] { 0, 3, 0, 0, 0, 0 }, 3, PillOfOne, BarOfOne)]
    [InlineData(new[] { 1, 0, 0, 2, 0, 0 }, 3, PillOfTwo, BarOfTwo)]
    [InlineData(new[] { 1, 2, 3, 4, 5, 0 }, 15, PillOfFive, BarOfFive)]
    [InlineData(new[] { 0, 0, 1, 0, 0, 2 }, 3, PillOfOther, BarOfOther)]
    public void The_functions_of_the_pill_and_of_the_bar_draw_the_svg_of_the_reference(int[] counts, int total, string pill, string bar)
    {
        Assert.Equal(pill, HtmlReportWriter.Pill(counts, total));
        Assert.Equal(bar, HtmlReportWriter.Bar(counts, total));
    }

    [Fact]
    public void A_bar_with_a_count_of_zero_everywhere_is_an_svg_without_a_rect()
    {
        Assert.Equal(BarOfNothing, HtmlReportWriter.Bar(new int[6], 5));
        Assert.Equal(BarOfNothing, HtmlReportWriter.Bar(new int[6], 1));
    }

    [Fact]
    public void A_bar_is_drawn_against_the_longest_bar_of_its_chart()
    {
        // 8 of 9 is 88.89%: the position is rounded to the nearest hundredth of a percent, half up.
        Assert.Contains("width=\"88.89%\"", HtmlReportWriter.Bar([0, 0, 8, 0, 0, 0], 9), StringComparison.Ordinal);
        Assert.Contains("width=\"100.00%\"", HtmlReportWriter.Bar([0, 0, 9, 0, 0, 0], 9), StringComparison.Ordinal);
        Assert.Contains("x=\"66.67%\"", HtmlReportWriter.Bar([0, 0, 2, 1, 0, 0], 3), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(1, 3, 3333, "33.33%")]
    [InlineData(2, 3, 6667, "66.67%")]
    [InlineData(1, 8, 1250, "12.50%")]
    [InlineData(1, 1000, 10, "0.10%")]
    [InlineData(1, 30000, 0, "0.00%")]
    [InlineData(5, 5, 10000, "100.00%")]
    [InlineData(0, 7, 0, "0.00%")]
    [InlineData(1, 2, 5000, "50.00%")]
    [InlineData(1, 6, 1667, "16.67%")]
    [InlineData(1, 16, 625, "6.25%")]
    [InlineData(8, 9, 8889, "88.89%")]
    [InlineData(2_000_000_000, 2_000_000_000, 10000, "100.00%")]
    [InlineData(1_000_000_000, 2_000_000_000, 5000, "50.00%")]
    public void The_position_of_a_count_is_rounded_to_the_nearest_hundredth_of_a_percent(long count, long max, long hundredths, string text)
    {
        Assert.Equal(hundredths, HtmlReportWriter.Scale(count, max));
        Assert.Equal(text, HtmlReportWriter.Pct(hundredths));
    }

    [Fact]
    public void The_positions_do_not_use_the_sign_or_the_separator_of_the_culture()
    {
        using (CsvTestSupport.Culture("de-DE"))
        {
            Assert.Equal("33.33%", HtmlReportWriter.Pct(HtmlReportWriter.Scale(1, 3)));
        }

        using (CsvTestSupport.Culture("ar-SA"))
        {
            Assert.Equal("66.67%", HtmlReportWriter.Pct(HtmlReportWriter.Scale(2, 3)));
        }
    }

    // ------------------------------------------------------------------------------------------------------ the chart of algorithms

    // The result with a finding for each count of an algorithm: algorithm i has (count - i + 1) findings of the given priorities.
    private static ScanResult Algorithms9()
    {
        var findings = new List<Finding>();
        for (var i = 1; i <= 9; i++)
        {
            for (var k = 0; k < 10 - i; k++)
            {
                var priority = i == 8 ? (k == 0 ? FindingPriority.High : FindingPriority.Low) : i == 9 ? FindingPriority.Critical : FindingPriority.Medium;
                findings.Add(Of("alg-" + i, priority));
            }
        }

        return Result([Asset("a", "cert", Certificate())], findings);
    }

    [Fact]
    public async Task Eight_algorithms_give_eight_rows_and_no_row_other()
    {
        var result = Algorithms9();
        var eight = result with { Findings = [.. result.Findings.Where(f => f.Algorithm.Algorithm.Name != "alg-9")] };

        var document = await DocAsync(eight);

        var figure = Figure(document, Algorithms);
        Assert.Equal(
            ["<bdi>alg-1</bdi>=9", "<bdi>alg-2</bdi>=8", "<bdi>alg-3</bdi>=7", "<bdi>alg-4</bdi>=6", "<bdi>alg-5</bdi>=5", "<bdi>alg-6</bdi>=4", "<bdi>alg-7</bdi>=3", "<bdi>alg-8</bdi>=2"],
            Rows(figure));
        Assert.DoesNotContain("Other (", figure, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Nine_algorithms_give_seven_rows_and_a_row_that_sums_the_other_two()
    {
        var document = await DocAsync(Algorithms9());

        var figure = Figure(document, Algorithms);
        Assert.Equal(
            ["<bdi>alg-1</bdi>=9", "<bdi>alg-2</bdi>=8", "<bdi>alg-3</bdi>=7", "<bdi>alg-4</bdi>=6", "<bdi>alg-5</bdi>=5", "<bdi>alg-6</bdi>=4", "<bdi>alg-7</bdi>=3", "Other (2 algorithms)=3"],
            Rows(figure));
        AssertContains(figure, "<li><span class=\"rl\">Other (2 algorithms)</span><span class=\"rv\">3</span><svg class=\"bar\" width=\"100%\" height=\"12\" aria-hidden=\"true\" focusable=\"false\"><rect class=\"p1\" width=\"33.33%\" height=\"12\" rx=\"4\"><title>Low: 1</title></rect><rect class=\"p4\" x=\"0.00%\" width=\"11.11%\" height=\"12\"><title>Critical: 1</title></rect><rect class=\"p3\" x=\"11.11%\" width=\"11.11%\" height=\"12\"><title>High: 1</title></rect><rect class=\"p4\" width=\"4\" height=\"12\"><title>Critical: 1</title></rect><rect class=\"gap\" x=\"11.11%\" width=\"2\" height=\"12\" transform=\"translate(-1)\" /><rect class=\"gap\" x=\"22.22%\" width=\"2\" height=\"12\" transform=\"translate(-1)\" /></svg></li>\n");
        AssertContains(figure, "<tr><th scope=\"row\">Other (2 algorithms)</th><td class=\"n\">1</td><td class=\"n\">1</td><td class=\"n\">0</td><td class=\"n\">1</td><td class=\"n\">0</td><td class=\"n\">3</td></tr>\n");
        AssertContains(figure, "<tr><th scope=\"row\"><bdi>alg-7</bdi></th><td class=\"n\">0</td><td class=\"n\">0</td><td class=\"n\">3</td><td class=\"n\">0</td><td class=\"n\">0</td><td class=\"n\">3</td></tr>\n");
    }

    [Fact]
    public async Task Ten_algorithms_give_seven_rows_and_a_row_that_sums_the_other_three()
    {
        var result = Algorithms9();
        var ten = result with { Findings = [.. result.Findings, Of("alg-10")] };

        var document = await DocAsync(ten);

        var rows = Rows(Figure(document, Algorithms));
        Assert.Equal(8, rows.Length);
        Assert.Equal("Other (3 algorithms)=4", rows[^1]);
    }

    [Fact]
    public async Task Algorithms_with_the_same_total_are_ordered_by_name_ordinally()
    {
        var result = Result([Asset("a")], [Of("a"), Of("b"), Of("B"), Of("A"), Of("z"), Of("z"), Of("\u00E9")]);

        string document;
        using (CsvTestSupport.Culture("en-US"))
        {
            document = await DocAsync(result);
        }

        Assert.Equal(
            ["<bdi>z</bdi>=2", "<bdi>A</bdi>=1", "<bdi>B</bdi>=1", "<bdi>a</bdi>=1", "<bdi>b</bdi>=1", "<bdi>\u00E9</bdi>=1"],
            Rows(Figure(document, Algorithms)));
    }

    [Fact]
    public async Task Algorithm_names_that_differ_only_in_what_a_culture_ignores_are_two_rows()
    {
        // A culture compares a soft hyphen as nothing: only an ordinal comparison keeps these two names apart.
        var result = Result([Asset("a")], [Of("a"), Of("a\u00AD"), Of("a\u00AD")]);

        string document;
        using (CsvTestSupport.Culture("en-US"))
        {
            document = await DocAsync(result);
        }

        Assert.Equal(["<bdi>a?</bdi>=2", "<bdi>a</bdi>=1"], Rows(Figure(document, Algorithms)));
    }

    [Fact]
    public async Task A_null_and_an_empty_name_are_one_row_whose_head_is_a_dash()
    {
        var result = Result([Asset("a")], [Of(null), Of(string.Empty), Of(null), Of("rsa")]);

        var document = await DocAsync(result);

        Assert.Equal(["-=3", "<bdi>rsa</bdi>=1"], Rows(Figure(document, Algorithms)));
    }

    // ------------------------------------------------------------------------------------------------------ the table view of a chart

    [Fact]
    public async Task The_table_view_has_a_column_for_each_priority_and_one_for_the_total_and_no_column_other_without_a_priority_outside_the_enum()
    {
        var document = await DocAsync(WithPriorities(2, 2, 3));

        const string Header = "<thead><tr><th scope=\"col\">Algorithm</th><th scope=\"col\" class=\"n\">Critical</th><th scope=\"col\" class=\"n\">High</th><th scope=\"col\" class=\"n\">Medium</th><th scope=\"col\" class=\"n\">Low</th><th scope=\"col\" class=\"n\">Info</th><th scope=\"col\" class=\"n\">Total</th></tr></thead>\n";
        AssertContains(document, Header);
        AssertContains(document, "<tr><th scope=\"row\"><bdi>RSA-2048</bdi></th><td class=\"n\">0</td><td class=\"n\">1</td><td class=\"n\">2</td><td class=\"n\">0</td><td class=\"n\">0</td><td class=\"n\">3</td></tr>\n");
        Assert.Equal(1, Count(document, "<summary>Show as table</summary>"));
        Assert.DoesNotContain(">Other</th>", document, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_table_view_has_the_column_other_when_a_priority_is_outside_the_enum_and_the_total_counts_it()
    {
        var document = await DocAsync(WithPriorities(77, 2, 2));

        AssertContains(document, "<thead><tr><th scope=\"col\">Algorithm</th><th scope=\"col\" class=\"n\">Critical</th><th scope=\"col\" class=\"n\">High</th><th scope=\"col\" class=\"n\">Medium</th><th scope=\"col\" class=\"n\">Low</th><th scope=\"col\" class=\"n\">Info</th><th scope=\"col\" class=\"n\">Other</th><th scope=\"col\" class=\"n\">Total</th></tr></thead>\n");
        AssertContains(document, "<tr><th scope=\"row\"><bdi>RSA-2048</bdi></th><td class=\"n\">0</td><td class=\"n\">0</td><td class=\"n\">2</td><td class=\"n\">0</td><td class=\"n\">0</td><td class=\"n\">1</td><td class=\"n\">3</td></tr>\n");
    }

    [Fact]
    public async Task The_column_other_is_in_every_table_view_as_soon_as_one_finding_has_a_priority_outside_the_enum()
    {
        // The reference decides on the column from the count of the whole report, not from the rows of one chart, so the table of an
        // algorithm that has no such finding has the column too.
        var result = Result([Asset("a", "cert", Certificate())], [Of("rsa", FindingPriority.High), Of("ec", (FindingPriority)9)]);

        var document = await DocAsync(result);

        Assert.Equal(1, Count(document, "<th scope=\"col\" class=\"n\">Other</th><th scope=\"col\" class=\"n\">Total</th>"));
        AssertContains(document, "<tr><th scope=\"row\"><bdi>rsa</bdi></th><td class=\"n\">0</td><td class=\"n\">1</td><td class=\"n\">0</td><td class=\"n\">0</td><td class=\"n\">0</td><td class=\"n\">0</td><td class=\"n\">1</td></tr>\n");
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Model;

using static QDay.Reporting.Tests.CsvTestSupport;
using static QDay.Reporting.Tests.HtmlTestSupport;

namespace QDay.Reporting.Tests;

public class HtmlHostileValueTests
{
    private const string Probe = "zz-probe-zz";

    // The places that have a test of their own in HtmlReportWriterTests (the description is left out when it is empty, a scope without a
    // name shows its ID, the resource line falls back, an algorithm without a name is one row) or that cannot be null.
    private static readonly string[] PlacesWithTheirOwnTests =
        ["tool name", "tool version", "algorithm name", "description", "scope display name", "resource id", "asset id"];

    private static readonly string[] EverywhereValues =
    [
        "</script><script>alert(1)</script>",
        "</style>",
        "<!--",
        "-->",
        "]]>",
        "<![CDATA[",
        "\"><img src=x onerror=alert(1)>",
        "' onclick='x",
        "&lt;b&gt;",
        "&#39;",
        "javascript:alert(1)",
        "\uFFFE\uFFFF",
        "\uD800",
        string.Concat("hidden message".Select(c => char.ConvertFromUtf32(0xE0000 + c))),
        "\u202Eabc",
        new string('\u1100', 400),
        "a" + new string('\u0301', 400),
    ];

    // Runs of text that a browser cannot break into lines, because each is one grapheme cluster: conjoining Hangul jamo, and a letter with
    // hundreds of combining marks. A test cannot measure pixels: what it pins is that such a value arrives unchanged as the text of its bdi
    // element, in every place that the report writes, so that the style sheet is the only thing that has to keep the page from widening.
    private static readonly string[] UnbreakableRuns =
    [
        new string('\u1100', 400),
        new string('\u1161', 400),
        new string('\u11A8', 400),
        string.Concat(Enumerable.Repeat("\u1100\u1161\u11A8", 400)),
        "a" + new string('\u0301', 400),
    ];

    public static TheoryData<string, int> UnbreakableCases { get; } = UnbreakableData();

    public static TheoryData<string, int> AllCases { get; } = HostileData.Cases();

    public static TheoryData<string, int> NotEmptyCases { get; } = Filtered(HostileData.Places, v => v.Length > 0);

    public static TheoryData<string, int> WrittenCases { get; } = Filtered(WrittenPlaces, v => !string.IsNullOrWhiteSpace(v));

    public static TheoryData<string> NotWritten { get; } = [.. NotWrittenPlaces];

    public static TheoryData<string, bool> NullAndEmpty { get; } = NullAndEmptyCases();

    public static TheoryData<int> Everywhere { get; } = [.. Enumerable.Range(0, EverywhereValues.Length)];

    private static TheoryData<string, int> UnbreakableData()
    {
        var data = new TheoryData<string, int>();
        foreach (var place in WrittenPlaces)
        {
            for (var i = 0; i < UnbreakableRuns.Length; i++)
            {
                data.Add(place, i);
            }
        }

        return data;
    }

    private static TheoryData<string, int> Filtered(IEnumerable<string> places, Func<string, bool> keep)
    {
        var data = new TheoryData<string, int>();
        foreach (var place in places)
        {
            for (var i = 0; i < HostileData.Values.Length; i++)
            {
                if (HostileData.IsPossible(place, HostileData.Values[i]) && keep(HostileData.Values[i]))
                {
                    data.Add(place, i);
                }
            }
        }

        return data;
    }

    private static TheoryData<string, bool> NullAndEmptyCases()
    {
        var data = new TheoryData<string, bool>();
        foreach (var place in WrittenPlaces.Where(p => !PlacesWithTheirOwnTests.Contains(p)))
        {
            data.Add(place, true);
            data.Add(place, false);
        }

        return data;
    }

    [Fact]
    public void The_written_and_the_not_written_places_are_exactly_the_places_of_the_hostile_data()
    {
        var both = WrittenPlaces.Concat(NotWrittenPlaces).ToList();

        Assert.Equal(both.Count, both.Distinct(StringComparer.Ordinal).Count());
        Assert.Equal([.. HostileData.Places.Order(StringComparer.Ordinal)], [.. both.Order(StringComparer.Ordinal)]);
    }

    [Theory]
    [MemberData(nameof(AllCases))]
    public async Task A_value_in_any_place_leaves_a_document_that_passes_the_checker_with_one_script_and_one_style(string place, int index)
    {
        var document = await WriteHtmlAsync(BuildFor(place, HostileData.Values[index]));

        Assert.Equal(1, Count(document, "<script"));
        Assert.Equal(1, Count(document, "<style"));
    }

    [Theory]
    [MemberData(nameof(NotEmptyCases))]
    public async Task A_value_changes_the_text_of_bdi_elements_and_nothing_else(string place, int index)
    {
        var expected = Skeleton(await WriteHtmlAsync(BuildFor(place, "x")));

        var actual = Skeleton(await WriteHtmlAsync(BuildFor(place, HostileData.Values[index])));

        Assert.Equal(expected, actual);
    }

    [Theory]
    [MemberData(nameof(WrittenCases))]
    public async Task A_written_value_is_the_whole_text_of_a_bdi_element_after_the_cleaning(string place, int index)
    {
        var value = HostileData.Values[index];

        var texts = BdiTexts(await WriteHtmlAsync(BuildFor(place, value)));

        Assert.Contains(ReportText.Visible(value), texts);
    }

    [Theory]
    [MemberData(nameof(UnbreakableCases))]
    public async Task A_run_that_cannot_be_broken_into_lines_arrives_unchanged_as_the_text_of_its_bdi_element(string place, int index)
    {
        var value = UnbreakableRuns[index];

        var document = await WriteHtmlAsync(BuildFor(place, value));

        Assert.Equal(value, ReportText.Visible(value));
        Assert.Contains(value, BdiTexts(document));
        Assert.Contains("<bdi>" + value + "</bdi>", document, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(NotWritten))]
    public async Task A_value_in_a_place_that_is_not_written_does_not_reach_the_document(string place)
    {
        var document = await WriteHtmlAsync(BuildFor(place, Probe));

        Assert.DoesNotContain(Probe, document, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(NullAndEmpty))]
    public async Task A_null_and_an_empty_value_are_a_dash_where_any_other_value_is_a_bdi_element(string place, bool isNull)
    {
        var plain = await WriteHtmlAsync(WithTheOtherErrorCode(BuildFor(place, "zq"), place));
        var expected = plain.Replace("<bdi>zq</bdi>", "-", StringComparison.Ordinal);

        var actual = await WriteHtmlAsync(WithTheOtherErrorCode(BuildFor(place, isNull ? null! : string.Empty), place));

        Assert.NotEqual(plain, expected);
        Assert.Equal(expected, actual);
    }

    // The column of error codes of "Scopes" is there only when an outcome has a code, so a report whose only code is the value under
    // test changes its shape with the value. A second outcome with a code keeps the column in every report.
    private static ScanReport WithTheOtherErrorCode(ScanReport report, string place)
    {
        if (place != "outcome error code")
        {
            return report;
        }

        var result = report.Result;
        return new ScanReport(result with { Scopes = [.. result.Scopes, result.Scopes[0] with { ErrorCode = "keep" }] }, report.ToolVersion, report.ToolName);
    }

    [Theory]
    [MemberData(nameof(Everywhere))]
    public async Task The_same_hostile_value_in_every_place_changes_only_the_text_of_bdi_elements(int index)
    {
        var expected = Skeleton(await WriteHtmlAsync(HostileData.BuildEverywhere("x")));

        var document = await WriteHtmlAsync(HostileData.BuildEverywhere(EverywhereValues[index]));

        Assert.Equal(expected, Skeleton(document));
        Assert.Contains("<bdi>" + Escape(ReportText.Visible(EverywhereValues[index])) + "</bdi>", document, StringComparison.Ordinal);
        Assert.Equal(1, Count(document, "<script"));
        Assert.Equal(1, Count(document, "<style"));
    }

    [Fact]
    public async Task The_five_characters_are_replaced_by_their_entities()
    {
        var report = Report(Result([Asset("a")], [Finding("a", title: "a&b<c>d\"e'f")]));

        var document = await WriteHtmlAsync(report);

        Assert.Contains("<bdi>a&amp;b&lt;c&gt;d&quot;e&#39;f</bdi>", document, StringComparison.Ordinal);
        Assert.Contains("a&b<c>d\"e'f", BdiTexts(document));
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Text.RegularExpressions;

using static QDay.Reporting.Tests.MarkdownTestSupport;

namespace QDay.Reporting.Tests;

public partial class MarkdownHostileValueTests
{
    private static readonly string[] AllowedLineStarts =
    [
        "# QDay report", "### ", "## Summary", "## What to migrate first", "## Details of the top findings", "## All findings", "## Not read",
        "## Not resolved", "## Scopes", "## How to read this report", "Written by ", "> **The scan is incomplete.**", "> read is not",
        "- Quantum-safe assets: ", "- Findings: ", "- Exposure: ", "- Who can fix it: ", "- Scopes scanned: ", "- Not read: ", "The ", "All ", "- Finding: `",
        "- `", "- Priority: ", "- Algorithm: ", "- Exposure: ", "- Resource: ", "- Certificate: subject `", "- SHA-256 thumbprint: `",
        "| ", "QDay reads", "at run time", "does not mean", "A finding's score", "quantum-vulnerable algorithm", "weakened algorithm",
        "exposure ", "authority ", "Priorities start", "40, low",
        "## Executive summary", "- Scan: ", "- Assets examined: ", "- Migrate first, findings by priority: ", "**Dated milestones**", "Each row counts", "Assets that are not quantum-safe",
        "Milestones are for", "Dates as published in these sources", "- NIST IR 8547", "- Executive Order 14412", "- OMB M-26-15",
    ];

    public static TheoryData<string, string> Cases()
    {
        var data = new TheoryData<string, string>();
        foreach (var place in Places)
        {
            foreach (var value in Hostile)
            {
                data.Add(place, value);
            }
        }

        return data;
    }

    [GeneratedRegex(@"^### \d+\. (`.*`|-)$")]
    private static partial Regex DetailHeading();

    [Theory]
    [MemberData(nameof(Cases))]
    public async Task A_hostile_value_is_never_markup_in_any_place(string place, string value)
    {
        var text = await WriteTextAsync(HostileReport(place, value));
        var lines = text.Split('\n');

        foreach (var line in lines)
        {
            var outside = OutsideCodeSpans(line);
            foreach (var marker in new[] { "](", "<script", "evil.example", "@someone", "# heading" })
            {
                Assert.DoesNotContain(marker, outside, StringComparison.Ordinal);
            }

            Assert.False(line.StartsWith('`'), line);
            Assert.True(line.Length == 0 || AllowedLineStarts.Any(p => line.StartsWith(p, StringComparison.Ordinal)), "Unexpected line start: " + line);
            if (line.StartsWith("### ", StringComparison.Ordinal))
            {
                Assert.Matches(DetailHeading(), line);
            }
        }
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public async Task Every_table_row_has_as_many_cells_as_its_header_under_both_ways_of_reading_an_escaped_pipe(string place, string value)
    {
        var text = await WriteTextAsync(HostileReport(place, value));
        var lines = text.Split('\n');

        var checkedRows = 0;
        string? header = null;
        foreach (var line in lines)
        {
            if (!line.StartsWith('|'))
            {
                header = null;
                continue;
            }

            header ??= line;
            foreach (var fromLeft in new[] { true, false })
            {
                Assert.Equal(CellCount(header, fromLeft), CellCount(line, fromLeft));
            }

            checkedRows++;
        }

        Assert.True(checkedRows > 10);
    }

    [Fact]
    public async Task A_line_break_in_a_value_does_not_start_a_new_line()
    {
        var text = await WriteTextAsync(HostileReport("title", "x\r\n# heading\n- item"));

        Assert.Contains("- Finding: `QDAY1001` `x  # heading - item`\n", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_value_is_written_as_a_code_span_in_every_place()
    {
        foreach (var place in Places)
        {
            var text = await WriteTextAsync(HostileReport(place, "MARK"));

            // The algorithm name is "EC-" and the value: the catalog builds the name of a curve it does not list from the text.
            var span = place == "algorithm name" ? "`EC-MARK`" : "`MARK`";
            Assert.Contains(span, text, StringComparison.Ordinal);
            Assert.DoesNotContain(text.Split('\n'), l => OutsideCodeSpans(l).Contains("MARK", StringComparison.Ordinal));
        }
    }
}

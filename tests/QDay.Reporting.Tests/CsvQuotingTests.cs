// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using static QDay.Reporting.Tests.CsvTestSupport;

namespace QDay.Reporting.Tests;

public class CsvQuotingTests
{
    [Theory]
    [InlineData("plain", "plain")]
    [InlineData("a,b", "\"a,b\"")]
    [InlineData("say \"hi\"", "\"say \"\"hi\"\"\"")]
    [InlineData("\"", "\"\"\"\"")]
    [InlineData("line1\r\nline2", "\"line1\r\nline2\"")]
    [InlineData("line1\nline2", "\"line1\nline2\"")]
    [InlineData(" leading", "\" leading\"")]
    [InlineData("trailing ", "\"trailing \"")]
    [InlineData(" ", "\" \"")]
    [InlineData("in side", "in side")]
    [InlineData("tab\tin", "tab\tin")]
    [InlineData("", "")]
    public async Task Quoting_is_applied_and_reads_back_unchanged(string value, string expectedRaw)
    {
        var (raw, parsed) = await RoundTripAsync(value);

        Assert.Equal(expectedRaw, raw);
        Assert.Equal(value, parsed);
    }

    [Theory]
    [InlineData("=1+1")]
    [InlineData("+1")]
    [InlineData("-1")]
    [InlineData("@SUM(A1)")]
    [InlineData("\tcmd")]
    [InlineData("\rcmd")]
    public async Task A_value_starting_with_a_formula_character_gets_a_single_quote(string value)
    {
        var (_, parsed) = await RoundTripAsync(value);

        Assert.Equal("'" + value, parsed);
    }

    [Theory]
    [InlineData("a=1")]
    [InlineData("a+1")]
    [InlineData("a-1")]
    [InlineData("a@b")]
    [InlineData("'=1")]
    [InlineData(" =1")]
    [InlineData("a\t")]
    public async Task A_formula_character_that_is_not_first_changes_nothing(string value)
    {
        var (_, parsed) = await RoundTripAsync(value);

        Assert.Equal(value, parsed);
    }

    [Fact]
    public async Task A_value_that_needs_both_steps_gets_both()
    {
        var (raw, parsed) = await RoundTripAsync("=1,2");

        Assert.Equal("\"'=1,2\"", raw);
        Assert.Equal("'=1,2", parsed);
    }

    [Fact]
    public async Task A_leading_carriage_return_is_neutralized_and_then_quoted()
    {
        var (raw, parsed) = await RoundTripAsync("\r=x");

        Assert.Equal("\"'\r=x\"", raw);
        Assert.Equal("'\r=x", parsed);
    }

    [Fact]
    public async Task A_formula_with_quotes_doubles_them_after_neutralizing()
    {
        var (raw, parsed) = await RoundTripAsync("=HYPERLINK(\"http://x\",\"y\")");

        Assert.Equal("\"'=HYPERLINK(\"\"http://x\"\",\"\"y\"\")\"", raw);
        Assert.Equal("'=HYPERLINK(\"http://x\",\"y\")", parsed);
    }

    [Fact]
    public async Task A_leading_space_before_a_formula_character_is_quoted_not_neutralized()
    {
        var (raw, parsed) = await RoundTripAsync(" =1");

        Assert.Equal("\" =1\"", raw);
        Assert.Equal(" =1", parsed);
    }

    [Fact]
    public async Task Values_are_never_shortened()
    {
        var value = "=" + new string('x', 100_000) + ",\"";

        var (_, parsed) = await RoundTripAsync(value);

        Assert.Equal("'" + value, parsed);
    }

    [Fact]
    public async Task Fields_from_assets_are_neutralized_too()
    {
        var asset = Asset("a1", "=cmd|' /C calc'!A0", Certificate(subject: "@evil"));
        var rows = await WriteRowsAsync(Result(assets: [asset], findings: [Finding("a1")]));

        Assert.Equal("'=cmd|' /C calc'!A0", rows[1][5]);
        Assert.Equal("'@evil", rows[1][19]);
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Reporting.Tests;

public class MarkdownCodeSpanTests
{
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void A_null_or_empty_value_is_a_dash_and_not_a_code_span(string? value)
    {
        Assert.Equal("-", MarkdownReportWriter.CodeSpan(value));
        Assert.Equal("-", MarkdownReportWriter.CodeSpan(value, inTable: true));
    }

    [Theory]
    [InlineData("plain", "`plain`")]
    [InlineData("two words", "`two words`")]
    [InlineData(" a ", "` a `")]
    [InlineData("a`b", "``a`b``")]
    [InlineData("a```b", "````a```b````")]
    [InlineData("a`b```c``d", "````a`b```c``d````")]
    [InlineData("`a", "`` `a ``")]
    [InlineData("a`", "`` a` ``")]
    [InlineData("`a`", "`` `a` ``")]
    [InlineData("`", "`` ` ``")]
    [InlineData("```", "```` ``` ````")]
    [InlineData("[x](https://evil.example)", "`[x](https://evil.example)`")]
    [InlineData("<script>", "`<script>`")]
    public void The_delimiter_is_one_longer_than_the_longest_run_of_backticks(string value, string expected)
    {
        Assert.Equal(expected, MarkdownReportWriter.CodeSpan(value));
        Assert.Equal(expected, MarkdownReportWriter.CodeSpan(value, inTable: true));
    }

    [Fact]
    public void A_pipe_is_kept_outside_a_table_and_escaped_in_a_table_cell()
    {
        Assert.Equal("`a|b`", MarkdownReportWriter.CodeSpan("a|b"));
        Assert.Equal("`a\\|b`", MarkdownReportWriter.CodeSpan("a|b", inTable: true));
        Assert.Equal("`\\|`", MarkdownReportWriter.CodeSpan("|", inTable: true));
        Assert.Equal("`\\|\\|`", MarkdownReportWriter.CodeSpan("||", inTable: true));
    }

    [Theory]
    [InlineData("a|b", "a\\|b")]
    [InlineData("a\\|b", "a\\\\\\|b")]
    [InlineData("a\\\\|b", "a\\\\\\\\\\|b")]
    [InlineData("a\\\\\\|b", "a\\\\\\\\\\\\\\|b")]
    public void In_a_table_a_run_of_n_backslashes_before_a_pipe_becomes_2n_plus_1(string value, string cell)
    {
        Assert.Equal("`" + cell + "`", MarkdownReportWriter.CodeSpan(value, inTable: true));
    }

    [Fact]
    public void In_a_table_the_runs_before_several_pipes_are_counted_separately()
    {
        // Two backslashes, a pipe, two backslashes, a pipe: each run gives 5 backslashes.
        Assert.Equal("`\\\\\\\\\\|\\\\\\\\\\|`", MarkdownReportWriter.CodeSpan("\\\\|\\\\|", inTable: true));
        // A run that a replaced character breaks is not a run before the pipe.
        Assert.Equal("`a\\\\ \\|b`", MarkdownReportWriter.CodeSpan("a\\\\\r|b", inTable: true));
    }

    [Fact]
    public void Backslashes_not_before_a_pipe_are_kept_and_nothing_is_changed_outside_a_table()
    {
        Assert.Equal("`a\\b`", MarkdownReportWriter.CodeSpan("a\\b", inTable: true));
        Assert.Equal("`a\\`", MarkdownReportWriter.CodeSpan("a\\", inTable: true));
        Assert.Equal("`a\\\\`", MarkdownReportWriter.CodeSpan("a\\\\", inTable: true));
        Assert.Equal("`a\\|b`", MarkdownReportWriter.CodeSpan("a\\|b"));
        Assert.Equal("`a\\\\|b`", MarkdownReportWriter.CodeSpan("a\\\\|b"));
    }

    [Theory]
    [InlineData("a\rb", "`a b`")]
    [InlineData("a\nb", "`a b`")]
    [InlineData("a\r\nb", "`a  b`")]
    [InlineData("a\tb", "`a b`")]
    [InlineData("a\0b", "`a b`")]
    [InlineData("a\u0085b", "`a b`")]
    [InlineData("a\u001Bb", "`a b`")]
    [InlineData("x\n# heading", "`x # heading`")]
    public void A_control_character_becomes_a_space(string value, string expected)
    {
        Assert.Equal(expected, MarkdownReportWriter.CodeSpan(value));
        Assert.Equal(expected, MarkdownReportWriter.CodeSpan(value, inTable: true));
    }

    [Theory]
    [InlineData("a\u202Eb", "`a?b`")]
    [InlineData("a\u200Bb", "`a?b`")]
    [InlineData("a\u2028b", "`a?b`")]
    [InlineData("a\u2029b", "`a?b`")]
    [InlineData("a\u00ADb", "`a?b`")]
    public void A_hidden_character_or_a_lone_surrogate_becomes_a_question_mark(string value, string expected)
    {
        Assert.Equal(expected, MarkdownReportWriter.CodeSpan(value));
        Assert.Equal(expected, MarkdownReportWriter.CodeSpan(value, inTable: true));
    }

    // A tag character, a musical format character, a language tag, a variation selector (BMP and supplementary), a Hangul filler, a
    // combining grapheme joiner and a reserved code point of the "invisible by default" range.
    [Theory]
    [InlineData(0xE0041)]
    [InlineData(0x1D173)]
    [InlineData(0xE0001)]
    [InlineData(0xE0100)]
    [InlineData(0xFE0F)]
    [InlineData(0x3164)]
    [InlineData(0x034F)]
    [InlineData(0x2065)]
    public void A_code_point_that_is_invisible_by_default_becomes_one_question_mark(int codePoint)
    {
        var value = "a" + char.ConvertFromUtf32(codePoint) + "b";

        Assert.Equal("`a?b`", MarkdownReportWriter.CodeSpan(value));
        Assert.Equal("`a?b`", MarkdownReportWriter.CodeSpan(value, inTable: true));
    }

    [Theory]
    [InlineData(0x1F600)]
    [InlineData(0x10000)]
    public void A_visible_surrogate_pair_is_kept(int codePoint)
    {
        var pair = char.ConvertFromUtf32(codePoint);

        Assert.Equal(2, pair.Length);
        Assert.Equal("`a" + pair + "b`", MarkdownReportWriter.CodeSpan("a" + pair + "b"));
        Assert.Equal("`a" + pair + "b`", MarkdownReportWriter.CodeSpan("a" + pair + "b", inTable: true));
    }

    [Fact]
    public void In_a_table_a_replaced_or_kept_pair_ends_the_run_of_backslashes_before_a_pipe()
    {
        // One backslash, a hidden pair, a pipe: the run before the pipe is empty, so the pipe gets one backslash.
        Assert.Equal("`\\?\\|`", MarkdownReportWriter.CodeSpan("\\" + char.ConvertFromUtf32(0xE0041) + "|", inTable: true));
        Assert.Equal("`\\" + char.ConvertFromUtf32(0x1F600) + "\\|`", MarkdownReportWriter.CodeSpan("\\" + char.ConvertFromUtf32(0x1F600) + "|", inTable: true));
    }

    [Theory]
    [InlineData("\uD83D\uDE00", "`\uD83D\uDE00`")]
    [InlineData("caf\u00E9 \u4E2D\u6587", "`caf\u00E9 \u4E2D\u6587`")]
    public void A_valid_surrogate_pair_and_other_text_are_kept(string value, string expected)
    {
        Assert.Equal(expected, MarkdownReportWriter.CodeSpan(value));
    }

    [Fact]
    public void The_result_is_never_cut_and_has_no_line_break()
    {
        var value = new string('x', 100_000) + "\r\n" + new string('y', 100_000);

        var span = MarkdownReportWriter.CodeSpan(value);

        Assert.Equal(value.Length + 2, span.Length);
        Assert.DoesNotContain('\n', span);
        Assert.DoesNotContain('\r', span);
    }

    [Fact]
    public void A_surrogate_without_its_partner_becomes_a_question_mark_and_a_valid_pair_next_to_it_is_kept()
    {
        // Built at run time: an attribute argument cannot hold a lone surrogate.
        var high = ((char)0xD83D).ToString();
        var low = ((char)0xDE00).ToString();
        var pair = high + low;

        Assert.Equal("`a?b`", MarkdownReportWriter.CodeSpan("a" + high + "b"));
        Assert.Equal("`a?b`", MarkdownReportWriter.CodeSpan("a" + low + "b"));
        Assert.Equal("`a?`", MarkdownReportWriter.CodeSpan("a" + high));
        Assert.Equal("`" + pair + "?`", MarkdownReportWriter.CodeSpan(pair + high));
        Assert.Equal("`?" + pair + "`", MarkdownReportWriter.CodeSpan(low + pair));
        Assert.Equal("`??`", MarkdownReportWriter.CodeSpan(low + high));
        Assert.Equal("`a?b`", MarkdownReportWriter.CodeSpan("a" + high + "b", inTable: true));
    }
}

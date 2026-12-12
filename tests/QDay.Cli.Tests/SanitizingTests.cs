// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Globalization;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

using QDay.Core.Model;

namespace QDay.Cli.Tests;

public class SanitizingTests
{
    [Theory]
    [InlineData("a\u0000b", "a?b")]
    [InlineData("a\u001bb", "a?b")]
    [InlineData("a\u007fb", "a?b")]
    [InlineData("a\u0085b", "a?b")]
    [InlineData("a\tb", "a?b")]
    [InlineData("a\rb", "a?b")]
    [InlineData("a\nb", "a?b")]
    [InlineData("\u001b[31mred\u001b[0m", "?[31mred?[0m")]
    [InlineData("a\r\nb", "a??b")]
    public void A_control_character_becomes_a_question_mark(string value, string expected)
    {
        Assert.Equal(expected, ConsoleText.Sanitize(value));
    }

    [Theory]
    [InlineData("a\u202Eb", "a?b")]
    [InlineData("a\u202Db", "a?b")]
    [InlineData("a\u2066b", "a?b")]
    [InlineData("a\u200Bb", "a?b")]
    [InlineData("a\u200Fb", "a?b")]
    [InlineData("a\u00ADb", "a?b")]
    [InlineData("a\uFEFFb", "a?b")]
    public void A_character_of_the_format_category_becomes_a_question_mark(string value, string expected)
    {
        Assert.Equal(expected, ConsoleText.Sanitize(value));
    }

    [Theory]
    [InlineData("a\u2028b", "a?b")]
    [InlineData("a\u2029b", "a?b")]
    public void A_line_separator_and_a_paragraph_separator_become_a_question_mark(string value, string expected)
    {
        Assert.Equal(expected, ConsoleText.Sanitize(value));
    }

    // A lone surrogate cannot be written in an attribute argument (the metadata of an attribute is UTF-8), so the cases come from a member.
    public static TheoryData<string, string> LoneSurrogates => new()
    {
        { "a\uD83Db", "a?b" },
        { "a\uDE00b", "a?b" },
        { "a\uD83D", "a?" },
        { "\uDE00\uD83D", "??" },
        { "\uD83D\uD83D\uDE00", "?\uD83D\uDE00" },
    };

    [Theory]
    [MemberData(nameof(LoneSurrogates))]
    public void A_surrogate_that_is_not_part_of_a_valid_pair_becomes_a_question_mark(string value, string expected)
    {
        Assert.Equal(expected, ConsoleText.Sanitize(value));
    }

    [Fact]
    public void A_valid_surrogate_pair_stays()
    {
        Assert.Equal("a\uD83D\uDE00b", ConsoleText.Sanitize("a\uD83D\uDE00b"));
    }

    // The rule is by code point: a supplementary character is a pair of chars, and its category is the one of the code point.
    [Theory]
    [InlineData("a\U000E0041b", "a?b")]
    [InlineData("a\U000E007Fb", "a?b")]
    [InlineData("a\U0001D173b", "a?b")]
    [InlineData("a\U0001D17Ab", "a?b")]
    [InlineData("a\U000F0000b", "a?b")]
    [InlineData("a\U0010FFFDb", "a?b")]
    [InlineData("a\U000E0001b", "a?b")]
    public void A_supplementary_character_that_is_invisible_or_private_becomes_one_question_mark_and_not_two(string value, string expected)
    {
        var result = ConsoleText.Sanitize(value);

        Assert.Equal(expected, result);
        Assert.Equal(3, result.Length);
    }

    [Theory]
    [InlineData("a\uE000b", "a?b")]
    [InlineData("a\uF8FFb", "a?b")]
    [InlineData("a\uFFFEb", "a?b")]
    [InlineData("a\uFFFFb", "a?b")]
    [InlineData("a\uFDD0b", "a?b")]
    [InlineData("a\u0378b", "a?b")]
    public void A_private_use_character_and_a_noncharacter_of_the_basic_multilingual_plane_become_a_question_mark(string value, string expected)
    {
        Assert.Equal(expected, ConsoleText.Sanitize(value));
    }

    [Theory]
    [InlineData(0xE0041)]
    [InlineData(0xE007F)]
    [InlineData(0x1D173)]
    [InlineData(0xF0000)]
    [InlineData(0xFFFE)]
    [InlineData(0xFFFF)]
    [InlineData(0xE000)]
    public void The_code_points_of_the_brief_are_in_a_category_that_the_rule_replaces(int codePoint)
    {
        var category = CharUnicodeInfo.GetUnicodeCategory(codePoint);

        Assert.Contains(category, new[] { UnicodeCategory.Format, UnicodeCategory.PrivateUse, UnicodeCategory.OtherNotAssigned });
    }

    [Theory]
    [InlineData(0x1F600)]
    [InlineData(0x1F9E1)]
    [InlineData(0x20000)]
    [InlineData(0x1D11E)]
    public void A_valid_pair_of_a_visible_character_stays(int codePoint)
    {
        var value = "a" + char.ConvertFromUtf32(codePoint) + "b";

        Assert.Equal(value, ConsoleText.Sanitize(value));
    }

    [Fact]
    public void A_pair_that_is_replaced_does_not_leave_a_half_behind_next_to_a_pair_that_stays()
    {
        var emoji = char.ConvertFromUtf32(0x1F600);

        Assert.Equal("?" + emoji + "?", ConsoleText.Sanitize("\U000E0041" + emoji + "\U000E007F"));
    }

    [Fact]
    public void A_pair_whose_197th_and_198th_char_are_the_two_halves_is_not_split_by_the_cut()
    {
        var value = new string('a', 196) + "\U0001F600" + new string('b', 10);

        var result = ConsoleText.Sanitize(value);

        Assert.Equal(new string('a', 196) + "...", result);
        Assert.Equal(199, result.Length);
        Assert.False(char.IsSurrogate(result[195]));
    }

    [Fact]
    public void A_pair_that_ends_at_the_197th_char_stays_whole_when_the_value_is_cut()
    {
        var value = new string('a', 195) + "\U0001F600" + new string('b', 10);

        var result = ConsoleText.Sanitize(value);

        Assert.Equal(new string('a', 195) + "\U0001F600" + "...", result);
        Assert.Equal(200, result.Length);
    }

    [Fact]
    public void A_replaced_pair_counts_as_one_char_for_the_length_of_the_value()
    {
        // 150 tag characters are 300 chars as pairs and 150 once they are question marks: the value is not cut.
        var value = string.Concat(Enumerable.Repeat("\U000E0041", 150));

        Assert.Equal(new string('?', 150), ConsoleText.Sanitize(value));
    }

    [Theory]
    [InlineData("plain text with spaces")]
    [InlineData("caf\u00e9 \u00fcber \u65e5\u672c")]
    [InlineData("/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg")]
    public void An_ordinary_value_is_unchanged(string value)
    {
        Assert.Equal(value, ConsoleText.Sanitize(value));
    }

    [Fact]
    public void A_missing_value_is_empty_and_a_field_shows_a_dash_for_it()
    {
        Assert.Equal(string.Empty, ConsoleText.Sanitize(null));
        Assert.Equal(string.Empty, ConsoleText.Sanitize(string.Empty));
        Assert.Equal("-", ConsoleText.Field(null));
        Assert.Equal("-", ConsoleText.Field(string.Empty));
        Assert.Equal("x", ConsoleText.Field("x"));
    }

    [Theory]
    [InlineData(1, 1)]
    [InlineData(199, 199)]
    [InlineData(200, 200)]
    [InlineData(201, 200)]
    [InlineData(300, 200)]
    [InlineData(5000, 200)]
    public void A_value_longer_than_200_characters_is_cut_to_197_plus_three_dots(int length, int expectedLength)
    {
        var result = ConsoleText.Sanitize(new string('a', length));

        Assert.Equal(expectedLength, result.Length);
        if (length > 200)
        {
            Assert.Equal(new string('a', 197) + "...", result);
        }
    }

    [Fact]
    public void The_cut_never_splits_a_surrogate_pair()
    {
        var value = new string('a', 196) + "\uD83D\uDE00" + "bbb";

        var result = ConsoleText.Sanitize(value);

        // 197 characters would end in the first half of the pair, so that half is dropped as well.
        Assert.Equal(new string('a', 196) + "...", result);
    }

    [Theory]
    [InlineData(1999, 1999)]
    [InlineData(2000, 2000)]
    [InlineData(2001, 2000)]
    [InlineData(5000, 2000)]
    public void A_message_is_cut_only_at_2000_characters(int length, int expectedLength)
    {
        var result = ConsoleText.SanitizeMessage(new string('a', length));

        Assert.Equal(expectedLength, result.Length);
        if (length > 2000)
        {
            Assert.Equal(new string('a', 1997) + "...", result);
        }
    }

    [Fact]
    public void A_message_is_not_cut_at_200_characters()
    {
        var message = new string('a', 250);

        Assert.Equal(message, ConsoleText.SanitizeMessage(message));
    }

    [Theory]
    [InlineData("a\u001b[31mb", "a?[31mb")]
    [InlineData("a\r\nb", "a??b")]
    [InlineData("a\u202Eb", "a?b")]
    [InlineData("a\U000E0041b", "a?b")]
    [InlineData("a\uE000b", "a?b")]
    [InlineData("a\uD83D\uDE00b", "a\uD83D\uDE00b")]
    public void A_message_is_made_safe_by_the_same_rule_for_each_character_as_a_value(string value, string expected)
    {
        Assert.Equal(expected, ConsoleText.SanitizeMessage(value));
        Assert.Equal(ConsoleText.Sanitize(value), ConsoleText.SanitizeMessage(value));
    }

    [Fact]
    public void A_lone_surrogate_in_a_message_becomes_a_question_mark()
    {
        // A lone surrogate cannot be written in an attribute argument, so it is built here.
        Assert.Equal("a?b", ConsoleText.SanitizeMessage("a" + '\uD83D' + "b"));
    }

    [Fact]
    public void The_cut_of_a_message_never_splits_a_surrogate_pair()
    {
        var value = new string('a', 1996) + "\U0001F600" + new string('b', 10);

        Assert.Equal(new string('a', 1996) + "...", ConsoleText.SanitizeMessage(value));
    }

    [Fact]
    public void A_missing_message_is_empty()
    {
        Assert.Equal(string.Empty, ConsoleText.SanitizeMessage(null));
        Assert.Equal(string.Empty, ConsoleText.SanitizeMessage(string.Empty));
    }

    [Theory]
    [InlineData("The value is not valid. (Parameter 'targets')", "The value is not valid.")]
    [InlineData("The value is not valid.", "The value is not valid.")]
    [InlineData("Mentions (Parameter 'x') in the middle.", "Mentions (Parameter 'x') in the middle.")]
    [InlineData("Ends with a quote and a bracket ')", "Ends with a quote and a bracket ')")]
    [InlineData("Two. (Parameter 'a') (Parameter 'b')", "Two. (Parameter 'a')")]
    public void Only_a_trailing_parameter_name_is_removed_from_the_message_of_an_argument_exception(string message, string expected)
    {
        Assert.Equal(expected, ConsoleText.WithoutParameterName(message));
    }

    [Fact]
    public void The_message_of_an_argument_exception_is_printed_without_its_parameter_name_and_made_safe()
    {
        var exception = new ArgumentException("bad \u001b[31mvalue", "options");

        Assert.EndsWith("(Parameter 'options')", exception.Message, StringComparison.Ordinal);
        Assert.Equal("bad ?[31mvalue", ConsoleText.ArgumentMessage(exception));
    }

    [Fact]
    public void Control_characters_are_replaced_before_the_cut()
    {
        var result = ConsoleText.Sanitize("\u001b" + new string('a', 300));

        Assert.Equal("?" + new string('a', 196) + "...", result);
    }

    [Fact]
    public async Task Hostile_asset_names_cannot_reach_standard_output()
    {
        var environment = new TestEnvironment();
        environment.Scan.Assets.AddRange(
        [
            Named("colour", "red\u001b[31m-name"),
            Named("lines", "line1\r\nline2"),
            Named("reorder", "evil\u202Egnp.exe"),
            Named("long", new string('x', 300)),
        ]);

        await environment.RunAsync("scan", "--quiet", "--top", "10");

        var output = environment.OutText;
        Assert.DoesNotContain('\u001b', output);
        Assert.DoesNotContain('\r', output);
        Assert.DoesNotContain('\u202E', output);
        Assert.Contains("red?[31m-name", output, StringComparison.Ordinal);
        Assert.Contains("line1??line2", output, StringComparison.Ordinal);
        Assert.Contains("evil?gnp.exe", output, StringComparison.Ordinal);
        Assert.Contains(new string('x', 197) + "...", output, StringComparison.Ordinal);
        Assert.DoesNotContain(new string('x', 198), output, StringComparison.Ordinal);

        // A name cannot start a new line: five lines of summary, the 13 lines of the milestones, an empty line, the title, the header and one row for each of the four findings.
        Assert.Equal(25, environment.OutLines.Length);
        Assert.All(environment.OutLines, line => Assert.True(line.Length <= LongestPossibleLine, line));
    }

    [Fact]
    public async Task Invisible_supplementary_characters_in_names_cannot_reach_standard_output()
    {
        var environment = new TestEnvironment();
        environment.Scan.Assets.AddRange(
        [
            Named("tag", "tag\U000E0041\U000E007F-name"),
            Named("music", "music\U0001D173-name"),
            Named("private", "private\uE000\U000F0000-name"),
            Named("emoji", "emoji\U0001F600-name"),
        ]);

        await environment.RunAsync("scan", "--quiet", "--top", "10");

        Assert.Contains("tag??-name", environment.OutText, StringComparison.Ordinal);
        Assert.Contains("music?-name", environment.OutText, StringComparison.Ordinal);
        Assert.Contains("private??-name", environment.OutText, StringComparison.Ordinal);
        Assert.Contains("emoji\U0001F600-name", environment.OutText, StringComparison.Ordinal);
        Assert.DoesNotContain(char.ConvertFromUtf32(0xE0041), environment.OutText, StringComparison.Ordinal);
        Assert.DoesNotContain(char.ConvertFromUtf32(0x1D173), environment.OutText, StringComparison.Ordinal);
    }

    // The widest line is a table row: seven cells of at most 200 characters, the six separators and the indent.
    private const int LongestPossibleLine = (7 * ConsoleText.MaxLength) + (6 * 2) + 2;

    [Fact]
    public async Task Hostile_values_of_skipped_resources_and_unresolved_targets_cannot_reach_standard_output()
    {
        var environment = new TestEnvironment();
        environment.Scan.Assets.Add(TestAssets.Safe());
        environment.Scan.Skipped.Add(TestAssets.Skipped("/fake/\u001b]0;title\u0007", SkipReason.Forbidden, "Code\r\nInjected", "type\u202E"));
        environment.Scan.Unresolved.Add(TestAssets.Unresolved("/subscriptions/\u2028x", SkipReason.NotFound, "\u0085"));

        await environment.RunAsync("scan", "--quiet");

        Assert.DoesNotContain('\u001b', environment.OutText);
        Assert.DoesNotContain('\u0007', environment.OutText);
        Assert.DoesNotContain('\r', environment.OutText);
        Assert.DoesNotContain('\u202E', environment.OutText);
        Assert.DoesNotContain('\u2028', environment.OutText);
        Assert.DoesNotContain('\u0085', environment.OutText);
        Assert.Contains("Code??Injected", environment.OutText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Hostile_values_cannot_reach_standard_error_either()
    {
        var environment = new TestEnvironment();
        environment.Scan.Scopes[0] = new ScanScopeBuilder("fake", "vault", "scope\u001b[1", "Name\u202E\r\nnext").Build();
        environment.Scan.Before = context => context.Logger.Log(LogLevel.Warning, 0, "log\u001b[31m line\r\nnext", null, static (state, _) => state);

        await environment.RunAsync("scan");

        Assert.DoesNotContain('\u001b', environment.ErrorText);
        Assert.DoesNotContain('\r', environment.ErrorText);
        Assert.DoesNotContain('\u202E', environment.ErrorText);
        Assert.Contains("warn: log?[31m line??next", environment.ErrorLines);
        Assert.Contains("[1/1] vault Name???next: fake.analyzer", environment.ErrorLines);
    }

    private static CryptoAsset Named(string id, string name) => TestAssets.Vulnerable(id, name);

    [Theory]
    [InlineData(1)]
    [InlineData(199)]
    [InlineData(200)]
    public void A_value_that_fits_is_returned_unchanged(int length)
    {
        var value = new string('a', length);

        Assert.Equal(value, ConsoleText.Sanitize(value));
    }

    [Fact]
    public void A_message_of_exactly_2000_characters_is_returned_unchanged()
    {
        var message = new string('m', 2000);

        Assert.Equal(message, ConsoleText.SanitizeMessage(message));
    }

    [Fact]
    public async Task A_report_path_of_250_characters_is_printed_whole()
    {
        var scan = new FakeScan();
        var result = await scan.CreateEngine(NullLoggerFactory.Instance).RunAsync(null, TestContext.Current.CancellationToken);
        var path = "/" + new string('d', 248) + "x";
        Assert.Equal(250, path.Length);

        var lines = ScanSummary.Format(result, "v", 20, [path]);

        Assert.Contains("  " + path, lines);
    }
}

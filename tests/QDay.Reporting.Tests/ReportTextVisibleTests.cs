// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;

namespace QDay.Reporting.Tests;

public class ReportTextVisibleTests
{
    // The cases are in an array and a theory takes the index: a lone surrogate does not survive being an attribute argument.
    private static readonly (string? Input, string Expected)[] Cases =
    [
        (null, string.Empty),
        (string.Empty, string.Empty),
        ("plain text, \u00E9 \u4E2D", "plain text, \u00E9 \u4E2D"),
        ("a\tb", "a b"),
        ("a\nb", "a b"),
        ("a\r\nb", "a  b"),
        ("a\u0085b", "a b"),
        ("a\u0000b\u001Bc\u007Fd", "a b c d"),
        ("a\u202Eb", "a?b"),
        ("a\u200Bb", "a?b"),
        ("a\u2028b", "a?b"),
        ("a\uFE0Fb", "a?b"),
        ("a" + "\uDB40\uDC41" + "b", "a?b"),
        ("a\uD83D\uDE00b", "a\uD83D\uDE00b"),
        ("a\uD800b", "a?b"),
        ("a\uDC00b", "a?b"),
        ("a\uD800", "a?"),
        ("\uDC00", "?"),
        ("a\uD800\uD83D\uDE00b", "a?\uD83D\uDE00b"),
        ("a\uD800\uDB40\uDC41b", "a??b"),
        ("\uDB40\uDC41\uDB40\uDC42", "??"),
        ("\uD83D\uDE00\uD83D", "\uD83D\uDE00?"),
        ("{0} [x](y) <&>", "{0} [x](y) <&>"),
    ];

    public static TheoryData<int> Indexes() => [.. Enumerable.Range(0, Cases.Length)];

    [Theory]
    [MemberData(nameof(Indexes))]
    public void Visible_cleans_a_value_for_people(int index)
    {
        var (input, expected) = Cases[index];

        Assert.Equal(expected, ReportText.Visible(input));
    }

    [Theory]
    [InlineData("")]
    [InlineData("plain text")]
    [InlineData("a \u00E9 \u4E2D \uD83D\uDE00 z")]
    public void Visible_returns_the_same_instance_when_nothing_has_to_change(string value)
    {
        Assert.Same(value, ReportText.Visible(value));
    }

    [Fact]
    public void Visible_keeps_the_length_of_a_value_made_of_ordinary_characters_and_a_hidden_pair_becomes_one_character()
    {
        Assert.Equal(3, ReportText.Visible("a\uDB40\uDC41b").Length);
        Assert.Equal(1, ReportText.Visible("\uDB40\uDC41").Length);
    }

    [Fact]
    public void A_long_value_with_one_control_character_at_the_end_is_cleaned()
    {
        var value = new string('a', 100_000) + "\u0001";

        var cleaned = ReportText.Visible(value);

        Assert.Equal(new string('a', 100_000) + " ", cleaned);
    }

    [Theory]
    [InlineData(2026, 12, 10, 8, 16, 45, 0, "2026-12-10T08:16:45Z")]
    [InlineData(2026, 12, 10, 8, 16, 45, 2, "2026-12-10T06:16:45Z")]
    [InlineData(2026, 1, 1, 0, 30, 0, 1, "2025-12-31T23:30:00Z")]
    [InlineData(2026, 12, 10, 23, 30, 0, -3, "2026-12-11T02:30:00Z")]
    public void UtcSeconds_gives_the_time_in_utc_to_the_second(int year, int month, int day, int hour, int minute, int second, int offsetHours, string expected)
    {
        var value = new DateTimeOffset(year, month, day, hour, minute, second, TimeSpan.FromHours(offsetHours));

        Assert.Equal(expected, ReportText.UtcSeconds(value));
    }

    [Theory]
    [InlineData("ar-SA")]
    [InlineData("th-TH")]
    [InlineData("tr-TR")]
    public void UtcSeconds_does_not_depend_on_the_culture(string name)
    {
        var value = new DateTimeOffset(2026, 12, 10, 8, 16, 45, 123, TimeSpan.Zero);
        var previous = CultureInfo.CurrentCulture;
        CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(name);
        try
        {
            Assert.Equal("2026-12-10T08:16:45Z", ReportText.UtcSeconds(value));
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }
}

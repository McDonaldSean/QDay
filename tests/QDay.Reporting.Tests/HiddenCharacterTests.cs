// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Text;

using static QDay.Reporting.Tests.CsvTestSupport;
using static QDay.Reporting.Tests.MarkdownTestSupport;

namespace QDay.Reporting.Tests;

public class HiddenCharacterTests
{
    // A sentence spelled in tag characters (U+E0020 to U+E007E mirror ASCII), then a BMP and a supplementary variation selector.
    private static readonly string TagSentence = string.Concat("hidden message".Select(c => char.ConvertFromUtf32(0xE0000 + c)));

    private static readonly string Hidden = "seen" + TagSentence + "️" + char.ConvertFromUtf32(0xE0100) + "end";

    // 14 tag characters and 2 variation selectors, each one code point and so one question mark.
    private const string ExpectedBody = "seen????????????????end";

    // The scanner's own copy of what is invisible by default: the code points of the Unicode property Default_Ignorable_Code_Point
    // (DerivedCoreProperties-18.0.0.txt), whatever their category, and the categories Format, line separator and paragraph separator.
    // It does not call ReportText.IsHidden, so that a mistake in the product code is not repeated here.
    private static readonly (int First, int Last)[] DefaultIgnorable =
    [
        (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F), (0x200B, 0x200F),
        (0x202A, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8),
        (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF),
    ];

    private static List<int> HiddenCodePoints(string text)
    {
        var found = new List<int>();
        foreach (var rune in text.EnumerateRunes())
        {
            var value = rune.Value;
            var category = CharUnicodeInfo.GetUnicodeCategory(value);
            if (category is UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator
                || DefaultIgnorable.Any(r => value >= r.First && value <= r.Last))
            {
                found.Add(value);
            }
        }

        return found;
    }

    [Fact]
    public void The_scanner_finds_the_hidden_code_points_of_the_value_it_is_used_for()
    {
        // 14 tag characters and 2 variation selectors; "seen" and "end" are visible.
        Assert.Equal(16, HiddenCodePoints(Hidden).Count);
        Assert.Empty(HiddenCodePoints("seen end é 中 😀"));
    }

    [Fact]
    public async Task A_sentence_in_tag_characters_and_a_variation_selector_never_reach_the_markdown_document()
    {
        var text = await WriteTextAsync(EveryPlaceReport(Hidden));

        Assert.Empty(HiddenCodePoints(text));
        // The value is there, with one question mark for each hidden code point.
        Assert.Contains("### 1. `" + ExpectedBody + "`\n", text, StringComparison.Ordinal);
        Assert.Contains("Written by `" + ExpectedBody + "` `" + ExpectedBody + "`.", text, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(MarkdownPlaces))]
    public async Task A_hidden_sentence_is_replaced_in_each_place_of_the_markdown_document(string place)
    {
        var text = await WriteTextAsync(HostileReport(place, Hidden));

        Assert.Empty(HiddenCodePoints(text));
        Assert.Contains(ExpectedBody, text, StringComparison.Ordinal);
    }

    public static TheoryData<string> MarkdownPlaces() => [.. Places];

    [Fact]
    public async Task The_csv_keeps_every_character_because_it_is_data_for_programs()
    {
        var bytes = await WriteBytesAsync(Result(skipped: [Skipped(Hidden)]));

        var rows = Parse(new UTF8Encoding(false, true).GetString(bytes));

        Assert.Equal(Hidden, rows[1][14]);
        Assert.Equal(16, HiddenCodePoints(rows[1][14]).Count);
    }
}

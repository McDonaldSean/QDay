// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Text.Json;

using QDay.Core.Model;

using static QDay.Reporting.Tests.CsvTestSupport;
using static QDay.Reporting.Tests.JsonTestSupport;
using static QDay.Reporting.Tests.SarifTestSupport;

namespace QDay.Reporting.Tests;

/// <summary>The texts of the messages are built from data and cleaned for people and for viewers (a brace is a placeholder, a bracket a link).</summary>
public class SarifMessageTextTests
{
    // The scanner's own copy of what is invisible by default, as in HiddenCharacterTests: it does not call ReportText.IsHidden.
    private static readonly (int First, int Last)[] DefaultIgnorable =
    [
        (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F), (0x200B, 0x200F),
        (0x202A, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8),
        (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF),
    ];

    private static readonly string[] Places =
    [
        "description", "title", "rule id",
        "skipped type", "skipped id", "skipped error code",
        "unresolved kind", "unresolved id", "unresolved error code",
        "scope analyzer", "scope kind", "scope id", "scope error code",
    ];

    // The places that get every value: the message of a result and the message of a notification. Every place is cleaned by the same
    // code, and the theory of the examples below puts each of its values in every place.
    private static readonly string[] EveryValueIn = ["description", "skipped error code"];

    public static TheoryData<string, int> Cases() => HostileData.Cases(Places, EveryValueIn);

    private static IEnumerable<int> HiddenCodePoints(string text)
    {
        foreach (var rune in text.EnumerateRunes())
        {
            var value = rune.Value;
            var category = System.Globalization.CharUnicodeInfo.GetUnicodeCategory(value);
            if (category is UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator
                || DefaultIgnorable.Any(r => value >= r.First && value <= r.Last))
            {
                yield return value;
            }
        }
    }

    private static bool HasControlCharacter(string text) => text.Any(c => c < 0x20 || (c >= 0x7F && c <= 0x9F));

    /// <summary>Every run of the same brace has an even length: each brace of the value was doubled and the fixed words hold none.</summary>
    private static bool BracesAreDoubled(string text)
    {
        foreach (var brace in new[] { '{', '}' })
        {
            var run = 0;
            foreach (var c in text.Append('\0'))
            {
                if (c == brace)
                {
                    run++;
                    continue;
                }

                if (run % 2 != 0)
                {
                    return false;
                }

                run = 0;
            }
        }

        return true;
    }

    private static ScanReport Build(string place, string value)
    {
        string V(string p) => p == place ? value : "x";

        var finding = Finding("a", V("rule id"), 50, V("title")) with { Description = V("description") };
        var skipped = new SkippedResource
        {
            ProviderName = "azure",
            ResourceId = V("skipped id"),
            ResourceType = V("skipped type"),
            Reason = SkipReason.Forbidden,
            ErrorCode = V("skipped error code"),
        };
        var unresolved = new UnresolvedTarget
        {
            ProviderName = "azure",
            Kind = V("unresolved kind"),
            Id = V("unresolved id"),
            Reason = SkipReason.NotFound,
            ErrorCode = V("unresolved error code"),
        };
        var scope = new ScanScope { ProviderName = "azure", Kind = V("scope kind"), Id = V("scope id") };
        var outcome = Outcome(ScopeStatus.Failed, scope, V("scope error code")) with { AnalyzerId = V("scope analyzer") };

        // The message of a finding is the description, then the title, then the rule ID: the earlier ones are empty for the later places.
        if (place == "title")
        {
            finding = finding with { Description = string.Empty };
        }
        else if (place == "rule id")
        {
            finding = finding with { Description = string.Empty, Title = string.Empty };
        }

        return Report(Result([], [finding], [skipped], [unresolved]) with { Status = ScanStatus.Partial, Scopes = [outcome] });
    }

    private static string MessageOf(JsonDocument document, string place) => place switch
    {
        "description" or "title" or "rule id" => Results(document)[0].GetProperty("message").GetProperty("text").GetString()!,
        _ when place.StartsWith("skipped", StringComparison.Ordinal) => NotificationText(document, "QDAY9002"),
        _ when place.StartsWith("unresolved", StringComparison.Ordinal) => NotificationText(document, "QDAY9003"),
        _ => NotificationText(document, "QDAY9004"),
    };

    [Theory]
    [MemberData(nameof(Cases))]
    public async Task A_message_holds_no_control_character_no_hidden_code_point_only_doubled_braces_and_no_bracket(string place, int index)
    {
        var value = HostileData.Values[index];
        using var document = await WriteAsync(Build(place, value));

        var text = MessageOf(document, place);

        Assert.False(string.IsNullOrEmpty(text));
        Assert.False(HasControlCharacter(text), "control character");
        Assert.Empty(HiddenCodePoints(text));
        Assert.True(BracesAreDoubled(text), text.Length > 300 ? "braces" : text);
        Assert.DoesNotContain('[', text);
        Assert.DoesNotContain(']', text);
    }

    private static string Cp(int codePoint) => char.ConvertFromUtf32(codePoint);

    // The value, then what the message must hold for it.
    private static readonly (string Value, string Cleaned)[] ExampleCases =
    [
        ("{0}", "{{0}}"),
        ("{", "{{"),
        ("}}", "}}}}"),
        ("[click](https://example.invalid)", "(click)(https://example.invalid)"),
        ("](", ")("),
        ("a\tb\r\nc", "a b  c"),
        ("x" + Cp(0x202E) + "abc", "x?abc"),
        ("x" + Cp(0x2028) + "y", "x?y"),
        ("x" + Cp(0xFE0F) + "y", "x?y"),
        ("x" + Cp(0xE0041) + "y", "x?y"),
        ("x" + Cp(0x85) + "y", "x y"),
        ("x\uD800y", "x?y"),
        ("caf" + Cp(0xE9) + " " + Cp(0x1F600), "caf" + Cp(0xE9) + " " + Cp(0x1F600)),
    ];

    public static TheoryData<int> Examples() => [.. Enumerable.Range(0, ExampleCases.Length)];

    [Theory]
    [MemberData(nameof(Examples))]
    public async Task The_value_is_cleaned_in_every_place_that_feeds_a_message(int index)
    {
        var (value, cleaned) = ExampleCases[index];
        foreach (var place in Places)
        {
            using var document = await WriteAsync(Build(place, value));

            var text = MessageOf(document, place);

            Assert.Contains(cleaned, text, StringComparison.Ordinal);
        }
    }


    [Fact]
    public async Task The_fixed_words_hold_no_brace_and_no_bracket_and_the_texts_are_exactly_as_specified()
    {
        using var document = await WriteAsync(Build("title", "T{0}"));

        Assert.Equal("T{{0}}", MessageOf(document, "title"));
        Assert.Equal("Skipped x 'x': Forbidden. Error code: x.", NotificationText(document, "QDAY9002"));
        Assert.Equal("Could not resolve x 'x': NotFound. Error code: x.", NotificationText(document, "QDAY9003"));
        Assert.Equal("The analyzer x failed on x 'x'. Error code: x.", NotificationText(document, "QDAY9004"));
    }

    [Fact]
    public async Task The_error_code_of_a_skipped_resource_goes_through_the_same_cleaning_as_every_other_value()
    {
        using var document = await WriteAsync(Build("skipped error code", "{0}[a](b)\t"));

        Assert.Equal("Skipped x 'x': Forbidden. Error code: {{0}}(a)(b) .", NotificationText(document, "QDAY9002"));
    }

    [Fact]
    public async Task The_values_of_the_property_bags_are_not_cleaned()
    {
        var finding = Finding("a", "QDAY1001", 50, "T{0}[x](y)\t") with { Description = "D{0}[x](y)\t" };
        using var document = await WriteAsync(Report(Result(findings: [finding])));

        Assert.Equal("D{{0}}(x)(y) ", Results(document)[0].GetProperty("message").GetProperty("text").GetString());
        Assert.Equal("T{0}[x](y)\t", Results(document)[0].GetProperty("properties").GetProperty("title").GetString());
    }
}

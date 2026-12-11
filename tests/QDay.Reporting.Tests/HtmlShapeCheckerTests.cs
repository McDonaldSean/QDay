// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Xunit.Sdk;

using static QDay.Reporting.Tests.HtmlTestSupport;
using static QDay.Reporting.Tests.MarkdownTestSupport;

namespace QDay.Reporting.Tests;

/// <summary>
/// The rules of <see cref="HtmlShapeChecker"/> are checked here: the document of the fixed report, which passes, is changed by one text
/// replacement and the checker must refuse it, for the reason that is named. A checker that accepts everything would let every other
/// test of the HTML report pass.
/// </summary>
public class HtmlShapeCheckerTests
{
    private static async Task<string> FixedAsync() => await WriteHtmlAsync(FixedReport());

    // Replaces the first occurrence, and fails when there is none, so that a replacement that matches nothing cannot pass for a refusal.
    private static string Replace(string document, string from, string to)
    {
        var at = document.IndexOf(from, StringComparison.Ordinal);
        Assert.True(at >= 0, "The fixed document does not hold: " + from);
        return string.Concat(document.AsSpan(0, at), to, document.AsSpan(at + from.Length));
    }

    private static void Refuses(string document, string reason)
    {
        var exception = Assert.ThrowsAny<XunitException>(() => HtmlShapeChecker.Verify(document));

        Assert.Contains(reason, exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_document_of_the_fixed_report_passes()
    {
        var document = await FixedAsync();

        HtmlShapeChecker.Verify(document);
    }

    [Fact]
    public async Task An_element_that_is_not_in_the_list_is_refused()
    {
        var document = await FixedAsync();

        Refuses(Replace(document, "<h1>QDay report</h1>", "<h1>QDay report</h1><blink>x</blink>"), "The element <blink> is not in the list");
        Refuses(Replace(document, "<main>", "<main xmlns=\"http://www.w3.org/1999/xhtml\">"), "is not in the list");
    }

    [Fact]
    public async Task An_attribute_that_is_not_in_the_list_is_refused()
    {
        var document = await FixedAsync();

        Refuses(Replace(document, "<p id=\"none\" hidden=\"hidden\">", "<p id=\"none\" onclick=\"x\" hidden=\"hidden\">"), "The attribute onclick of <p> is not in the list");
        Refuses(Replace(document, "<th scope=\"col\" class=\"n\" data-sort=\"n\">#</th>", "<th scope=\"col\" class=\"n\" data-sort=\"n\" aria-sort=\"ascending\">#</th>"), "The attribute aria-sort of <th> is not in the list");
    }

    // For every attribute of the list, a value that its shape must refuse. The attribute can have more than one.
    private static readonly (string Attribute, string Broken)[] BrokenValues =
    [
        ("lang", "de"),
        ("charset", "latin1"),
        ("http-equiv", "refresh"),
        ("content", "\u00E9"),
        ("name", "author"),
        ("class", "Meta"),
        ("id", "Not-read"),
        ("hidden", "yes"),
        ("type", "text"),
        ("autocomplete", "on"),
        ("spellcheck", "true"),
        ("value", "x"),
        ("checked", "yes"),
        ("scope", "cell"),
        ("colspan", "x"),
        ("href", "#not-read "),
        ("aria-labelledby", "H-overview"),
        ("aria-hidden", "false"),
        ("aria-live", "assertive"),
        ("data-p", "four"),
        ("data-p", string.Empty),
        ("data-e", "x"),
        ("data-r", "x"),
        ("data-sort", "x"),
        ("data-first", "a"),
        ("width", "10px"),
        ("width", "+10%"),
        ("width", "1e2%"),
        ("height", "12px"),
        ("x", "33.33"),
        ("rx", "4px"),
        ("transform", "translate(1)"),
        ("clip-path", "url(#other)"),
        ("focusable", "true"),
    ];

    // These attributes are in the part of the document that the check of the start covers, so that check is the one that refuses a change.
    private static readonly string[] InTheStart = ["lang", "charset", "http-equiv"];

    public static TheoryData<string, string> Broken { get; } = BrokenData();

    public static TheoryData<string> Names { get; } = [.. HtmlShapeChecker.AttributeNames];

    private static TheoryData<string, string> BrokenData()
    {
        var data = new TheoryData<string, string>();
        foreach (var (attribute, broken) in BrokenValues)
        {
            data.Add(attribute, broken);
        }

        return data;
    }

    // The place of the value of the first occurrence of the attribute in the document, outside the style sheet and the script. An attribute
    // of the start of the document is looked for from the first character, any other from the first meta element after the policy, so that
    // the policy (which the check of the start covers) is not the occurrence.
    private static (int Start, int End) Occurrence(string document, string attribute)
    {
        var style = (Start: document.IndexOf("<style>", StringComparison.Ordinal), End: document.IndexOf("</style>", StringComparison.Ordinal));
        var script = (Start: document.IndexOf("<script>", StringComparison.Ordinal), End: document.IndexOf("</script>", StringComparison.Ordinal));
        var needle = " " + attribute + "=\"";
        var from = InTheStart.Contains(attribute) ? 0 : document.IndexOf("<meta name=\"viewport\"", StringComparison.Ordinal);
        for (var at = document.IndexOf(needle, from, StringComparison.Ordinal); at >= 0; at = document.IndexOf(needle, at + 1, StringComparison.Ordinal))
        {
            if (at > style.Start && at < style.End || at > script.Start && at < script.End)
            {
                continue;
            }

            var valueStart = at + needle.Length;
            return (valueStart, document.IndexOf('"', valueStart));
        }

        Assert.Fail("The fixed document has no attribute " + attribute + " outside the style sheet and the script.");
        return default;
    }

    private static string WithValue(string document, string attribute, string value)
    {
        var (start, end) = Occurrence(document, attribute);
        return string.Concat(document.AsSpan(0, start), value, document.AsSpan(end));
    }

    [Fact]
    public void Every_attribute_of_the_list_has_a_broken_value_in_the_table_of_this_class_and_the_table_names_no_other()
    {
        Assert.Equal(31, HtmlShapeChecker.AttributeNames.Count);
        Assert.Equal([.. HtmlShapeChecker.AttributeNames.Order(StringComparer.Ordinal)], [.. BrokenValues.Select(b => b.Attribute).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)]);
    }

    [Theory]
    [MemberData(nameof(Broken))]
    public async Task A_value_of_the_wrong_shape_is_refused_for_every_attribute_of_the_list(string attribute, string broken)
    {
        var document = await FixedAsync();

        Refuses(WithValue(document, attribute, broken), InTheStart.Contains(attribute) ? "does not start with" : "has the wrong shape");
    }

    [Theory]
    [MemberData(nameof(Broken))]
    public void The_shape_of_every_attribute_of_the_list_refuses_its_broken_value(string attribute, string broken) =>
        Assert.False(HtmlShapeChecker.ShapeAccepts(attribute, broken));

    // A $ in a pattern also matches before a final line feed, and the shapes are anchored with \z: a line feed after a good value is refused.
    [Theory]
    [MemberData(nameof(Names))]
    public async Task A_final_line_feed_after_a_good_value_is_refused_for_every_attribute_of_the_list(string attribute)
    {
        var document = await FixedAsync();
        var (start, end) = Occurrence(document, attribute);

        Refuses(WithValue(document, attribute, document[start..end] + "&#10;"), InTheStart.Contains(attribute) ? "does not start with" : "has the wrong shape");
    }

    [Fact]
    public async Task A_script_that_comes_before_the_style_sheet_is_refused()
    {
        var document = await FixedAsync();
        var scriptStart = document.IndexOf("<script>", StringComparison.Ordinal);
        var scriptEnd = document.IndexOf("</script>\n", StringComparison.Ordinal) + "</script>\n".Length;
        var script = document[scriptStart..scriptEnd];
        var swapped = document.Remove(scriptStart, script.Length).Insert(document.IndexOf("<style>", StringComparison.Ordinal), script);

        Refuses(swapped, "The style element does not come before the script element");
    }

    [Fact]
    public async Task A_second_element_with_the_same_id_is_refused()
    {
        var document = await FixedAsync();

        Refuses(Replace(document, "id=\"h-not-read\"", "id=\"h-findings\""), "The id h-findings occurs twice");
    }

    [Fact]
    public async Task A_link_to_an_id_that_does_not_exist_is_refused()
    {
        var document = await FixedAsync();

        Refuses(Replace(document, "<a href=\"#not-read\">", "<a href=\"#nowhere\">"), "A link points to an id that does not exist");
        Refuses(Replace(document, "<a href=\"#not-read\">", "<a>"), "A link points to an id that does not exist");
        Refuses(Replace(document, "aria-labelledby=\"h-overview\"", "aria-labelledby=\"h-nowhere\""), "aria-labelledby names an id that does not exist");
    }

    [Fact]
    public async Task A_bdi_with_a_child_element_is_refused()
    {
        var document = await FixedAsync();

        Refuses(Replace(document, "<bdi>QDay</bdi>", "<bdi><span></span>QDay</bdi>"), "A bdi element has a child element");
    }

    [Theory]
    [InlineData("<bdi></bdi>")]
    [InlineData("<bdi />")]
    public async Task An_empty_bdi_is_refused(string empty)
    {
        var document = await FixedAsync();

        Refuses(Replace(document, "<bdi>QDay</bdi>", empty), "A bdi element is empty");
    }

    [Fact]
    public async Task A_bdi_may_hold_the_two_characters_that_xml_cannot_carry()
    {
        var document = await FixedAsync();

        HtmlShapeChecker.Verify(Replace(document, "<bdi>QDay</bdi>", "<bdi>\uFFFE\uFFFF</bdi>"));
    }

    [Fact]
    public async Task A_title_inside_an_svg_must_be_a_name_and_a_number()
    {
        var document = await FixedAsync();

        Refuses(Replace(document, "<title>Critical: 1</title>", "<title>Critical</title>"), "A title inside an svg has the wrong text");
        Refuses(Replace(document, "<title>Critical: 1</title>", "<title>Critical: 1\n</title>"), "A title inside an svg has the wrong text");
    }

    [Fact]
    public async Task A_second_h1_is_refused()
    {
        var document = await FixedAsync();

        Assert.ThrowsAny<XunitException>(() => HtmlShapeChecker.Verify(Replace(document, "<h1>QDay report</h1>", "<h1>QDay report</h1><h1>x</h1>")));
        Assert.ThrowsAny<XunitException>(() => HtmlShapeChecker.Verify(Replace(document, "<h1>QDay report</h1>", string.Empty)));
    }

    [Theory]
    [InlineData("<script>", "<script></script><script>")]
    [InlineData("</script>", "</script></script>")]
    [InlineData("<style>", "<style></style><style>")]
    [InlineData("</style>", "</style></style>")]
    public async Task A_second_script_or_style_element_is_refused(string from, string to)
    {
        var document = await FixedAsync();

        Refuses(Replace(document, from, to), "occurs more than once");
    }

    [Theory]
    [InlineData("<!-- x -->", "A comment start occurs")]
    [InlineData("<![CDATA[x]]>", "A CDATA section occurs")]
    public async Task A_comment_or_a_cdata_section_outside_the_style_sheet_and_the_script_is_refused(string markup, string reason)
    {
        var document = await FixedAsync();

        Refuses(Replace(document, "<main>\n", "<main>\n" + markup), reason);
    }

    [Fact]
    public async Task A_carriage_return_is_refused()
    {
        var document = await FixedAsync();

        Refuses(Replace(document, "<!DOCTYPE html>\n", "<!DOCTYPE html>\r\n"), "carriage return");
        Refuses(Replace(document, "<main>\n", "<main>\r\n"), "carriage return");
    }

    [Fact]
    public async Task A_start_tag_without_its_end_tag_is_refused()
    {
        var document = await FixedAsync();

        Refuses(Replace(document, "</header>\n", string.Empty), "not well-formed XML");
    }

    [Fact]
    public async Task The_start_and_the_end_of_the_document_are_fixed()
    {
        var document = await FixedAsync();

        Refuses(Replace(document, "<html lang=\"en\">", "<html lang=\"de\">"), "does not start with");
        Refuses(document + "\n", "does not end with");
        Refuses(document[..^1], "does not end with");
    }

    [Fact]
    public async Task The_style_sheet_and_the_script_must_be_the_ones_of_the_assets()
    {
        var document = await FixedAsync();

        Assert.ThrowsAny<XunitException>(() => HtmlShapeChecker.Verify(Replace(document, "<style>", "<style> ")));
        Assert.ThrowsAny<XunitException>(() => HtmlShapeChecker.Verify(Replace(document, "<script>", "<script>x")));
        Assert.ThrowsAny<XunitException>(() => HtmlShapeChecker.Verify(Replace(document, "</script>\n</body>", "</script>\n\n</body>")));
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text;

using static QDay.Reporting.Tests.CsvTestSupport;
using static QDay.Reporting.Tests.HtmlTestSupport;

namespace QDay.Reporting.Tests;

public class HtmlReportAssetsTests
{
    private const string StyleHash = "8mEhiT5eaTh3AdfJ0E2FMhqPmzCe8guj8mUWDrjwM64=";

    private const string ScriptHash = "gA5+3EbBlhY5mnpkGNeLaAQqlsWzZOed4GeOUk1PCPo=";

    public static TheoryData<string> Names { get; } = ["style sheet", "script"];

    private static string Asset(string name) => name == "script" ? Script : Style;

    private static string Hash(string text) => Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    [Theory]
    [MemberData(nameof(Names))]
    public void Every_character_is_printable_ascii_or_a_line_feed(string name)
    {
        var text = Asset(name);

        Assert.All(text, c => Assert.True(c is (>= ' ' and <= '~') or '\n', "U+" + ((int)c).ToString("X4", System.Globalization.CultureInfo.InvariantCulture)));
    }

    [Theory]
    [MemberData(nameof(Names))]
    public void The_text_does_not_start_or_end_with_a_line_feed(string name)
    {
        var text = Asset(name);

        Assert.NotEmpty(text);
        Assert.NotEqual('\n', text[0]);
        Assert.NotEqual('\n', text[^1]);
    }

    [Theory]
    [MemberData(nameof(Names))]
    public void The_text_cannot_end_its_element_or_start_a_comment(string name)
    {
        var text = Asset(name);

        foreach (var forbidden in new[] { "</style", "</script", "<!--", "]]>" })
        {
            Assert.DoesNotContain(forbidden, text, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void The_style_sheet_holds_no_less_than_sign_and_no_ampersand()
    {
        Assert.DoesNotContain('<', Style);
        Assert.DoesNotContain('&', Style);
    }

    // The tests cannot measure pixels. These are the rules that keep a value from the scan, which can be a run that no browser breaks into
    // lines, from making the page wider than the window: the box of every bdi is cut at the width of its place, and a cell of a grid or a
    // flex row that shows such a value can shrink.
    [Theory]
    [InlineData("bdi{direction:ltr;unicode-bidi:isolate;display:inline-block;max-width:100%;overflow:hidden;")]
    [InlineData("summary bdi{max-width:calc(100% - 2em)}")]
    [InlineData(".rows li{display:grid;grid-template-columns:minmax(0,1fr) auto;")]
    [InlineData(".rows .rl{min-width:0;overflow:hidden}")]
    [InlineData("dl.kv{display:grid;grid-template-columns:max-content minmax(0,1fr);")]
    [InlineData(".tile{min-width:0;")]
    [InlineData("#findings>tbody>tr:first-child>td{padding:0;min-width:0;max-width:100%}")]
    public void The_style_sheet_lets_a_value_from_the_scan_shrink_and_cuts_it_instead_of_widening_the_page(string rule)
    {
        Assert.Contains(rule, Style, StringComparison.Ordinal);
    }

    [Fact]
    public void The_two_hashes_are_the_ones_that_were_reviewed()
    {
        Assert.Equal(StyleHash, Hash(Style));
        Assert.Equal(ScriptHash, Hash(Script));
    }

    [Fact]
    public async Task A_written_report_names_both_hashes_in_its_policy_and_nothing_else_is_allowed()
    {
        var document = await WriteHtmlAsync(Report(Result()));

        Assert.Contains(
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'sha256-" + StyleHash + "'; script-src 'sha256-" + ScriptHash
            + "'; base-uri 'none'; form-action 'none'\" />\n",
            document,
            StringComparison.Ordinal);
        Assert.Equal(1, Count(document, "Content-Security-Policy"));
    }
}

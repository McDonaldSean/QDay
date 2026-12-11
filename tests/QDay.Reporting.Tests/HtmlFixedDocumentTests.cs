// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using static QDay.Reporting.Tests.HtmlTestSupport;
using static QDay.Reporting.Tests.MarkdownTestSupport;

namespace QDay.Reporting.Tests;

public class HtmlFixedDocumentTests
{
    [Fact]
    public async Task The_document_of_the_fixed_report_is_what_the_reference_wrote_for_it()
    {
        var expected = Lf(HtmlFixedDocument.BeforeStyle) + Style + Lf(HtmlFixedDocument.BetweenStyleAndScript) + Script + Lf(HtmlFixedDocument.AfterScript);

        var actual = await WriteHtmlAsync(FixedReport());

        if (!string.Equals(expected, actual, StringComparison.Ordinal))
        {
            var at = 0;
            while (at < expected.Length && at < actual.Length && expected[at] == actual[at])
            {
                at++;
            }

            Assert.Fail(
                "The documents differ from index " + at + ". Expected: " + Excerpt(expected, at) + " Actual: " + Excerpt(actual, at));
        }
    }

    private static string Excerpt(string text, int at) => "[" + text[at..Math.Min(at + 40, text.Length)] + "]";
}

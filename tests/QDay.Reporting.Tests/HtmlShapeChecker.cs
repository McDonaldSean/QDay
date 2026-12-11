// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

using Xunit.Sdk;

namespace QDay.Reporting.Tests;

/// <summary>
/// The shape that every HTML report must have, checked on the text of the document. It is the list that <c>check.mjs</c> applies in a
/// browser: the elements and attributes the writer is allowed to produce, and the shape of every attribute value. A value from the scan
/// is text of a <c>bdi</c> element and nothing else, so a document that passes has no markup, attribute or link that a value made.
/// </summary>
internal static class HtmlShapeChecker
{
    private const string Start = "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\" />\n<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; ";

    private const string End = "</body>\n</html>\n";

    private static readonly HashSet<string> Elements = new(StringComparer.Ordinal)
    {
        "html", "head", "meta", "title", "style", "body", "main", "header", "h1", "h2", "h3", "p", "strong", "a", "bdi", "dl", "div", "dt", "dd",
        "section", "figure", "figcaption", "svg", "clipPath", "g", "rect", "table", "thead", "tbody", "tr", "th", "td", "span", "ul", "li",
        "details", "summary", "label", "input", "fieldset", "legend", "select", "option", "button", "output", "script",
    };

    // The shape of the value of every attribute the writer produces, anchored at both ends (in .NET a $ also matches before a final
    // line feed). The attribute aria-sort is not in the list: only the script sets it, and a written document never has it.
    private static readonly Dictionary<string, Regex> Attributes = new(StringComparer.Ordinal)
    {
        ["lang"] = Shape("en"),
        ["charset"] = Shape("utf-8"),
        ["http-equiv"] = Shape("Content-Security-Policy"),
        ["content"] = Shape("[\\x20-\\x7E]*"),
        ["name"] = Shape("(?:viewport|color-scheme)"),
        ["class"] = Shape("[a-z0-9 -]+"),
        ["id"] = Shape("(?:[a-z0-9-]+|rule-QDAY[0-9]{4})"),
        ["hidden"] = Shape("(?:hidden)?"),
        ["type"] = Shape("(?:search|checkbox|button)"),
        ["autocomplete"] = Shape("off"),
        ["spellcheck"] = Shape("false"),
        ["value"] = Shape("-?[0-9]*"),
        ["checked"] = Shape("(?:checked)?"),
        ["scope"] = Shape("(?:col|row|rowgroup)"),
        ["colspan"] = Shape("[0-9]+"),
        ["href"] = Shape("(?:#[a-z0-9-]+|#rule-QDAY[0-9]{4})"),
        ["aria-labelledby"] = Shape("[a-z0-9-]+"),
        ["aria-hidden"] = Shape("true"),
        ["aria-live"] = Shape("polite"),
        ["data-p"] = Shape("-?[0-9]+"),
        ["data-e"] = Shape("-?[0-9]+"),
        ["data-r"] = Shape("-?[0-9]+"),
        ["data-sort"] = Shape("[npt]"),
        ["data-first"] = Shape("d"),
        ["width"] = Shape("(?:[0-9.]+%?)"),
        ["height"] = Shape("[0-9]+"),
        ["x"] = Shape("[0-9.]+%"),
        ["rx"] = Shape("[0-9]+"),
        ["transform"] = Shape("translate\\(-1\\)"),
        ["clip-path"] = Shape("url\\(#pill\\)"),
        ["focusable"] = Shape("false"),
    };

    /// <summary>The names of the attributes that have a shape in the list, in the order of the list.</summary>
    public static IReadOnlyList<string> AttributeNames { get; } = [.. Attributes.Keys];

    /// <summary>Tells whether the shape that the list has for an attribute accepts a value.</summary>
    public static bool ShapeAccepts(string attribute, string value) => Attributes[attribute].IsMatch(value);

    private static readonly Regex SvgTitle = Shape("[A-Za-z]+: -?[0-9]+");

    private static Regex Shape(string pattern) => new("\\A" + pattern + "\\z", RegexOptions.CultureInvariant);

    /// <summary>Throws an xUnit assertion failure that names the problem unless the document has the shape that every report has.</summary>
    public static void Verify(string document)
    {
        Assert.False(document.Contains('\r', StringComparison.Ordinal), "The document has a carriage return.");
        Assert.True(document.StartsWith(Start, StringComparison.Ordinal), "The document does not start with the doctype, the language, the charset and the start of the policy.");
        Assert.True(document.EndsWith(End, StringComparison.Ordinal), "The document does not end with </body> and </html>, each followed by one line feed.");

        var withoutAssets = CutAssets(document);
        Assert.False(withoutAssets.Contains("<!--", StringComparison.Ordinal), "A comment start occurs outside the style sheet and the script.");
        Assert.False(withoutAssets.Contains("<![CDATA[", StringComparison.Ordinal), "A CDATA section occurs outside the style sheet and the script.");

        var tree = Parse(withoutAssets.Replace('\uFFFE', '\uFFFD').Replace('\uFFFF', '\uFFFD'));
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var element in tree.Descendants())
        {
            var name = element.Name.LocalName;
            Assert.True(element.Name.NamespaceName.Length == 0 && Elements.Contains(name), "The element <" + name + "> is not in the list.");
            foreach (var attribute in element.Attributes())
            {
                var attributeName = attribute.Name.LocalName;
                Assert.True(attribute.Name.NamespaceName.Length == 0 && Attributes.ContainsKey(attributeName), "The attribute " + attributeName + " of <" + name + "> is not in the list.");
                Assert.True(Attributes[attributeName].IsMatch(attribute.Value), "The value of the attribute " + attributeName + " of <" + name + "> has the wrong shape: " + Excerpt(attribute.Value));
            }

            if (element.Attribute("id") is { } id)
            {
                Assert.True(ids.Add(id.Value), "The id " + id.Value + " occurs twice.");
            }
        }

        foreach (var element in tree.Descendants())
        {
            var name = element.Name.LocalName;
            if (name == "a")
            {
                var href = element.Attribute("href")?.Value;
                Assert.True(href is not null && href.StartsWith('#') && ids.Contains(href[1..]), "A link points to an id that does not exist: " + Excerpt(href ?? "(no href)"));
            }

            if (element.Attribute("aria-labelledby") is { } labelled)
            {
                Assert.True(ids.Contains(labelled.Value), "aria-labelledby names an id that does not exist: " + Excerpt(labelled.Value));
            }

            if (name == "bdi")
            {
                Assert.False(element.Elements().Any(), "A bdi element has a child element.");
                Assert.True(element.Value.Length > 0, "A bdi element is empty.");
            }

            if (name == "title" && element.Ancestors().Any(a => a.Name.LocalName == "svg"))
            {
                Assert.True(SvgTitle.IsMatch(element.Value), "A title inside an svg has the wrong text: " + Excerpt(element.Value));
            }
        }

        Assert.Equal(1, tree.Descendants().Count(e => e.Name.LocalName == "h1"));
    }

    private static string Excerpt(string text) => text.Length <= 60 ? text : text[..60] + "...";

    // The document without the text of the style sheet and without the text of the script. Each start tag and each end tag occurs once.
    private static string CutAssets(string document)
    {
        var style = Single(document, "<style>", "</style>");
        var script = Single(document, "<script>", "</script>");
        Assert.True(style.Start < script.Start, "The style element does not come before the script element.");
        Assert.Equal(HtmlTestSupport.Style, document[style.Start..style.End]);
        Assert.Equal(HtmlTestSupport.Script, document[script.Start..script.End]);
        Assert.Equal("</script>\n" + End, document[script.End..]);
        return string.Concat(document.AsSpan(0, style.Start), document.AsSpan(style.End, script.Start - style.End), document.AsSpan(script.End));
    }

    // The place of the text between a start tag and an end tag that each occur exactly once.
    private static (int Start, int End) Single(string document, string open, string close)
    {
        var start = document.IndexOf(open, StringComparison.Ordinal);
        Assert.True(start >= 0, "There is no " + open + " in the document.");
        Assert.True(document.IndexOf(open, start + open.Length, StringComparison.Ordinal) < 0, open + " occurs more than once.");
        var end = document.IndexOf(close, StringComparison.Ordinal);
        Assert.True(end >= 0, "There is no " + close + " in the document.");
        Assert.True(document.IndexOf(close, end + close.Length, StringComparison.Ordinal) < 0, close + " occurs more than once.");
        Assert.True(end >= start + open.Length, close + " comes before " + open + ".");
        return (start + open.Length, end);
    }

    private static XElement Parse(string text)
    {
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null };
        try
        {
            using var reader = XmlReader.Create(new StringReader(text), settings);
            return XDocument.Load(reader, LoadOptions.PreserveWhitespace).Root!;
        }
        catch (XmlException exception)
        {
            throw new XunitException("The document is not well-formed XML: " + exception.Message);
        }
    }
}

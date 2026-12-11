// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Text;
using System.Text.RegularExpressions;

using QDay.Core.Algorithms;
using QDay.Core.Model;

namespace QDay.Reporting.Tests;

/// <summary>Helpers for the tests of the HTML writer: write a report and check the document, and read the text of the <c>bdi</c> elements.</summary>
internal static partial class HtmlTestSupport
{
    /// <summary>The places of <see cref="HostileData.Places"/> that the HTML report writes: each one is the text of a <c>bdi</c> element.</summary>
    public static readonly string[] WrittenPlaces =
    [
        "tool name", "tool version", "asset id", "asset name", "resource id", "resource type", "subject", "issuer", "sha256 thumbprint",
        "rule id", "title", "description", "finding asset id", "factor name", "factor reason", "algorithm name", "skipped resource id",
        "skipped resource type", "skipped error code", "unresolved kind", "unresolved id", "unresolved error code", "scope kind",
        "scope id of scope", "scope display name", "analyzer", "outcome error code",
    ];

    /// <summary>The places of <see cref="HostileData.Places"/> that the HTML report does not write at all.</summary>
    public static readonly string[] NotWrittenPlaces =
    [
        "provider id", "account id", "scope id", "parent resource id", "region", "serial number", "sha1 thumbprint", "subject alternative name",
        "key usage", "extended key usage", "property key", "property value", "finding id", "skipped provider", "unresolved provider",
        "scope provider", "scope account id", "scope parent id",
    ];

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>The style sheet as the writer writes it: with line feeds.</summary>
    public static string Style => Lf(HtmlReportAssets.StyleSheet);

    /// <summary>The script as the writer writes it: with line feeds.</summary>
    public static string Script => Lf(HtmlReportAssets.Script);

    public static string Lf(string text) => text.ReplaceLineEndings("\n");

    /// <summary>Joins lines with a line feed after each of them, whatever the line ends of the source file are.</summary>
    public static string Lines(params string[] lines) => string.Join("\n", lines) + "\n";

    /// <summary>Writes a report, decodes the bytes strictly as UTF-8 and checks the document with <see cref="HtmlShapeChecker"/>.</summary>
    public static async Task<string> WriteHtmlAsync(ScanReport report)
    {
        var text = Decode(await WriteRawAsync(report));
        HtmlShapeChecker.Verify(text);
        return text;
    }

    /// <summary>Writes a report and returns the bytes, after the same checks as <see cref="WriteHtmlAsync"/>.</summary>
    public static async Task<byte[]> WriteHtmlBytesAsync(ScanReport report)
    {
        var bytes = await WriteRawAsync(report);
        HtmlShapeChecker.Verify(Decode(bytes));
        return bytes;
    }

    private static async Task<byte[]> WriteRawAsync(ScanReport report)
    {
        using var stream = new MemoryStream();
        await new HtmlReportWriter().WriteAsync(report, stream, TestContext.Current.CancellationToken);
        return stream.ToArray();
    }

    private static string Decode(byte[] bytes) => StrictUtf8.GetString(bytes);

    [GeneratedRegex("<bdi>([^<]*)</bdi>", RegexOptions.CultureInvariant)]
    private static partial Regex Bdi();

    [GeneratedRegex("&(amp|lt|gt|quot|#39);", RegexOptions.CultureInvariant)]
    private static partial Regex Entity();

    /// <summary>The text of every <c>bdi</c> element in document order, with the five entities turned back into their characters.</summary>
    public static List<string> BdiTexts(string document) =>
        [.. Bdi().Matches(document).Select(m => Entity().Replace(m.Groups[1].Value, Unescape))];

    /// <summary>The document with the text of every <c>bdi</c> element removed.</summary>
    public static string Skeleton(string document) => Bdi().Replace(document, "<bdi></bdi>");

    private static string Unescape(Match entity) => entity.Groups[1].Value switch
    {
        "amp" => "&",
        "lt" => "<",
        "gt" => ">",
        "quot" => "\"",
        _ => "'",
    };

    /// <summary>
    /// A report with a value outside the enum in every field that the HTML writer reads as an enum, and negative numbers everywhere a
    /// number is written: the priority, the score, the points of a factor, every weight and every threshold, the horizon year and the
    /// three counts of a scope. A culture whose minus sign is another character would show in the document.
    /// </summary>
    public static ScanReport NegativeReport()
    {
        var finding = CsvTestSupport.Finding("a", score: -5) with
        {
            Priority = (FindingPriority)(-1),
            Algorithm = CsvTestSupport.Finding("a").Algorithm with { Role = (AlgorithmRole)(-2) },
            Safety = (QuantumSafety)(-3),
            Exposure = (ExposureType)(-4),
            Remediability = (Remediability)(-5),
            Factors = [new ScoreFactor { Name = "f", Points = -3, Reason = "r" }],
        };
        var weights = new QDay.Core.Scoring.ScoringWeights
        {
            VulnerableAlgorithm = -41,
            UnknownAlgorithm = -22,
            WeakenedAlgorithm = -13,
            TransitionalAlgorithm = -4,
            ConfidentialityExposure = -37,
            AuthenticationExposure = -11,
            CertificateAuthority = -16,
            ValidBeyondHorizon = -17,
            Expired = -31,
            HorizonYear = -5,
            CriticalThreshold = -91,
            HighThreshold = -71,
            MediumThreshold = -51,
            LowThreshold = -9,
        };
        var outcome = MarkdownTestSupport.Outcome() with { Status = (ScopeStatus)(-8), ResourcesExamined = -12, ResourcesSkipped = -1, AssetsFound = -2 };
        var result = CsvTestSupport.Result(
            [CsvTestSupport.Asset("a")],
            [finding],
            [CsvTestSupport.Skipped() with { Reason = (SkipReason)(-6) }],
            [CsvTestSupport.Unresolved() with { Reason = (SkipReason)(-7) }]) with
        {
            Status = (ScanStatus)(-9),
            Scopes = [outcome],
            Weights = weights,
        };
        return CsvTestSupport.Report(result);
    }

    /// <summary>The five replacements of the writer, written again: &amp; &lt; &gt; &quot; and the apostrophe as <c>&amp;#39;</c>.</summary>
    public static string Escape(string text) =>
        text.Replace("&", "&amp;", StringComparison.Ordinal).Replace("<", "&lt;", StringComparison.Ordinal).Replace(">", "&gt;", StringComparison.Ordinal)
            .Replace("\"", "&quot;", StringComparison.Ordinal).Replace("'", "&#39;", StringComparison.Ordinal);

    /// <summary>The number of times a text occurs in another, ordinally and without overlap.</summary>
    public static int Count(string text, string needle)
    {
        var count = 0;
        for (var at = text.IndexOf(needle, StringComparison.Ordinal); at >= 0; at = text.IndexOf(needle, at + needle.Length, StringComparison.Ordinal))
        {
            count++;
        }

        return count;
    }

    /// <summary>The text from the first occurrence of <paramref name="from"/> to the first <paramref name="to"/> after it, both included.</summary>
    public static string Between(string document, string from, string to)
    {
        var start = document.IndexOf(from, StringComparison.Ordinal);
        Assert.True(start >= 0, "not found: " + from);
        var end = document.IndexOf(to, start, StringComparison.Ordinal);
        Assert.True(end >= 0, "not found after " + from + ": " + to);
        return document[start..(end + to.Length)];
    }

    /// <summary>
    /// The report of <see cref="HostileData.Build(string, string)"/>, changed in the places where that report does not write the value: the
    /// asset ID shows only in the resource line of an asset without a resource ID, the ID of a scope only when the scope has no display name,
    /// and the name of an algorithm is the name of the algorithm itself, not <c>EC-</c> and the name (the catalog builds that for a curve).
    /// </summary>
    public static ScanReport BuildFor(string place, string value)
    {
        var report = HostileData.Build(place, value);
        var result = report.Result;
        switch (place)
        {
            case "asset id":
                result = result with { Assets = [.. result.Assets.Select(a => a with { Location = a.Location with { ResourceId = null! } })] };
                break;
            case "scope id of scope":
                result = result with { Scopes = [.. result.Scopes.Select(o => o with { Scope = o.Scope with { DisplayName = null } })] };
                break;
            case "algorithm name":
                var use = new AlgorithmUse { Algorithm = CycloneDxTestSupport.Make(value, AlgorithmFamily.Rsa), Role = AlgorithmRole.PublicKey };
                result = result with { Findings = [.. result.Findings.Select(f => f with { Algorithm = use })] };
                break;
        }

        return new ScanReport(result, report.ToolVersion, report.ToolName);
    }
}

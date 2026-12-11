// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Algorithms;
using QDay.Core.Model;
using QDay.Core.Scoring;

using static QDay.Reporting.Tests.CsvTestSupport;
using static QDay.Reporting.Tests.HtmlTestSupport;

namespace QDay.Reporting.Tests;

/// <summary>
/// What the HTML report says, one statement per test. The expected pieces of markup are what the reference generator writes for the same
/// report; the checker of <see cref="HtmlTestSupport.WriteHtmlAsync"/> has already accepted every document.
/// </summary>
public class HtmlReportWriterTests
{
    private const string NoteStart = "<p class=\"note\"><strong>The scan is incomplete.</strong> ";

    private const string NoteEnd = "What could not be read is not in the results.";

    private const string NotReadLink = "<a href=\"#not-read\">Not read</a>";

    private const string NotResolvedLink = "<a href=\"#not-resolved\">Not resolved</a>";

    private const string ScopesLink = "<a href=\"#scopes\">Scopes</a>";

    private static Task<string> DocAsync(ScanResult result) => WriteHtmlAsync(Report(result));

    private static Finding WithPriority(FindingPriority priority) => Finding("a") with { Priority = priority };

    private static CryptoAsset AssetWithCertificate() => Asset("a", "cert", Certificate());

    private static void AssertContains(string document, string expected) => Assert.Contains(expected, document, StringComparison.Ordinal);

    // ------------------------------------------------------------------------------------------------------ header

    [Theory]
    [InlineData(0, "Unknown")]
    [InlineData(1, "Complete")]
    [InlineData(2, "Partial")]
    [InlineData(3, "Nothing scanned")]
    [InlineData(4, "4")]
    [InlineData(77, "77")]
    [InlineData(-1, "-1")]
    public async Task The_status_line_names_the_tool_the_time_and_the_label_of_the_scan_status(int status, string label)
    {
        var document = await DocAsync(Result() with { Status = (ScanStatus)status });

        AssertContains(document, "<p class=\"meta\">Written by <bdi>QDay</bdi> <bdi>1.2.3</bdi>. Scan finished 2030-01-01 00:01 UTC. Status: <strong>" + label + "</strong>.</p>\n");
    }

    [Theory]
    [InlineData(2031, 5, 6, 23, 30, 5, "2031-05-06 18:30")]
    [InlineData(2031, 5, 6, 20, 0, -12, "2031-05-07 08:00")]
    [InlineData(2031, 1, 1, 1, 7, 14, "2030-12-31 11:07")]
    public async Task The_time_of_the_scan_is_written_in_utc_to_the_minute(int year, int month, int day, int hour, int minute, int offsetHours, string expected)
    {
        var completed = new DateTimeOffset(year, month, day, hour, minute, 59, TimeSpan.FromHours(offsetHours));

        var document = await DocAsync(Result() with { CompletedAt = completed });

        AssertContains(document, ". Scan finished " + expected + " UTC. Status:");
    }

    [Fact]
    public async Task The_tool_name_and_version_are_the_ones_of_the_report()
    {
        var document = await WriteHtmlAsync(new ScanReport(Result(), "9.8.7-beta", "Other tool"));

        AssertContains(document, "Written by <bdi>Other tool</bdi> <bdi>9.8.7-beta</bdi>. Scan finished");
    }

    [Fact]
    public async Task A_complete_scan_without_anything_left_out_has_no_note()
    {
        var scopes = new[] { JsonTestSupport.Outcome(ScopeStatus.Completed), JsonTestSupport.Outcome(ScopeStatus.Partial), JsonTestSupport.Outcome(ScopeStatus.Unknown) };

        var document = await DocAsync(Result() with { Scopes = scopes });

        Assert.DoesNotContain("class=\"note\"", document, StringComparison.Ordinal);
        Assert.DoesNotContain("The scan is incomplete", document, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(1, 0, 0, "1 resource could not be read. ", " See " + NotReadLink + ".")]
    [InlineData(2, 0, 0, "2 resources could not be read. ", " See " + NotReadLink + ".")]
    [InlineData(0, 1, 0, "1 target could not be resolved. ", " See " + NotResolvedLink + ".")]
    [InlineData(0, 3, 0, "3 targets could not be resolved. ", " See " + NotResolvedLink + ".")]
    [InlineData(0, 0, 1, "1 scope failed. ", " See " + ScopesLink + ".")]
    [InlineData(0, 0, 2, "2 scopes failed. ", " See " + ScopesLink + ".")]
    [InlineData(1, 1, 0, "1 resource could not be read and 1 target could not be resolved. ", " See " + NotReadLink + " and " + NotResolvedLink + ".")]
    [InlineData(1, 0, 2, "1 resource could not be read and 2 scopes failed. ", " See " + NotReadLink + " and " + ScopesLink + ".")]
    [InlineData(0, 2, 1, "2 targets could not be resolved and 1 scope failed. ", " See " + NotResolvedLink + " and " + ScopesLink + ".")]
    [InlineData(1, 2, 3, "1 resource could not be read, 2 targets could not be resolved and 3 scopes failed. ", " See " + NotReadLink + ", " + NotResolvedLink + " and " + ScopesLink + ".")]
    public async Task The_note_of_an_incomplete_scan_counts_what_was_left_out_and_links_to_it(int skipped, int unresolved, int failed, string counts, string links)
    {
        var result = Result(
            skipped: [.. Enumerable.Range(0, skipped).Select(i => Skipped("/s/" + i))],
            unresolved: [.. Enumerable.Range(0, unresolved).Select(_ => Unresolved())]) with
        {
            Scopes = [.. Enumerable.Range(0, failed).Select(i => JsonTestSupport.Outcome(ScopeStatus.Failed, JsonTestSupport.Scope("/subscriptions/" + i, "Scope " + i)))],
        };

        var document = await DocAsync(result);

        AssertContains(document, NoteStart + counts + NoteEnd + links + "</p>\n");
    }

    [Fact]
    public async Task The_note_links_to_the_scopes_only_when_a_scope_failed_and_not_whenever_there_is_a_scope()
    {
        var result = Result(skipped: [Skipped("/s/1")]) with { Scopes = [JsonTestSupport.Outcome(ScopeStatus.Completed)] };

        var document = await DocAsync(result);

        AssertContains(document, NoteStart + "1 resource could not be read. " + NoteEnd + " See " + NotReadLink + ".</p>\n");
        Assert.DoesNotContain(ScopesLink, document, StringComparison.Ordinal);
        Assert.DoesNotContain("scope failed", document, StringComparison.Ordinal);
        AssertContains(document, "<section id=\"scopes\"");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(77)]
    [InlineData(-1)]
    public async Task A_scan_that_is_not_complete_says_so_even_when_nothing_is_listed(int status)
    {
        var document = await DocAsync(Result() with { Status = (ScanStatus)status });

        AssertContains(document, NoteStart + NoteEnd + "</p>\n");
        Assert.DoesNotContain(" See ", document, StringComparison.Ordinal);
        Assert.DoesNotContain("could not be resolved", document, StringComparison.Ordinal);
        Assert.DoesNotContain("failed. ", document, StringComparison.Ordinal);
    }

    // ------------------------------------------------------------------------------------------------------ tiles

    private static string Tile(string name, string value, string? note = null) =>
        "<div class=\"tile\"><dt>" + name + "</dt><dd class=\"tv\">" + value + "</dd>" + (note is null ? string.Empty : "<dd>" + note + "</dd>") + "</div>\n";

    // Counts in which the sum of no two neighbours is the sum of two others (1+2, 2+4, 4+8, 8+16), so that a tile that sums the wrong
    // priorities shows another number.
    [Fact]
    public async Task The_five_tiles_are_the_verdict_the_findings_the_critical_and_high_ones_the_scopes_and_what_was_not_read_in_this_order()
    {
        var priorities = new[] { (FindingPriority.Critical, 1), (FindingPriority.High, 2), (FindingPriority.Medium, 4), (FindingPriority.Low, 8), ((FindingPriority)9, 16) };
        var findings = priorities.SelectMany(p => Enumerable.Range(0, p.Item2).Select(_ => WithPriority(p.Item1))).ToList();
        var result = Result(
            [AssetWithSafety("a", QuantumSafety.Safe), AssetWithSafety("b", QuantumSafety.Vulnerable), Asset("c")],
            findings,
            [Skipped("/s/1"), Skipped("/s/2")],
            [Unresolved(), Unresolved(), Unresolved()]) with
        {
            Scopes = [JsonTestSupport.Outcome(), JsonTestSupport.Outcome(scope: JsonTestSupport.Scope("/subscriptions/2", "Staging"))],
        };

        var document = await DocAsync(result);

        AssertContains(document, Lines(
            "<dl class=\"tiles\">",
            "<div class=\"tile\"><dt>Quantum-safe assets</dt><dd class=\"tv\">1 of 3</dd><dd>2 not quantum-safe</dd></div>",
            "<div class=\"tile\"><dt>Findings</dt><dd class=\"tv\">31</dd></div>",
            "<div class=\"tile\"><dt>Critical and high</dt><dd class=\"tv\">3</dd></div>",
            "<div class=\"tile\"><dt>Scopes scanned</dt><dd class=\"tv\">2</dd></div>",
            "<div class=\"tile\"><dt>Not read</dt><dd class=\"tv\">5</dd><dd>2 resources, 3 targets</dd></div>",
            "</dl>"));
        Assert.DoesNotContain("Assets found", document, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("", "0 of 0", null)]
    [InlineData("S", "1 of 1", null)]
    [InlineData("S,S,S", "3 of 3", null)]
    [InlineData("V", "0 of 1", "1 not quantum-safe")]
    [InlineData("V,U,W", "0 of 3", "3 not quantum-safe")]
    [InlineData("S,V", "1 of 2", "1 not quantum-safe")]
    [InlineData("S,V,S,V,V", "2 of 5", "3 not quantum-safe")]
    [InlineData("T", "0 of 1", "1 not quantum-safe")]
    [InlineData("N", "0 of 1", "1 not quantum-safe")]
    [InlineData("X", "0 of 1", "1 not quantum-safe")]
    [InlineData("S,N", "1 of 2", "1 not quantum-safe")]
    [InlineData("S+S", "1 of 1", null)]
    public async Task The_tile_of_the_verdict_counts_the_assets_that_are_quantum_safe_and_has_a_note_only_for_the_others(string assets, string value, string? note)
    {
        var document = await DocAsync(Result(AssetsOf(assets)));

        AssertContains(document, Tile("Quantum-safe assets", value, note));
        Assert.Equal(note is null ? 0 : 1, Count(document, " not quantum-safe</dd>"));
    }

    [Theory]
    [InlineData("S+V")]
    [InlineData("V+S")]
    [InlineData("S+S+V")]
    [InlineData("S+T")]
    [InlineData("S+U")]
    [InlineData("S+W")]
    [InlineData("S+X")]
    public async Task An_asset_with_a_post_quantum_key_and_a_classical_signature_is_not_quantum_safe_whatever_the_order(string asset)
    {
        var document = await DocAsync(Result(AssetsOf(asset)));

        AssertContains(document, Tile("Quantum-safe assets", "0 of 1", "1 not quantum-safe"));
    }

    [Fact]
    public async Task The_verdict_comes_from_the_assets_and_not_from_the_findings()
    {
        var unsafeWithoutFinding = await DocAsync(Result([AssetWithSafety("a", QuantumSafety.Vulnerable)]));
        var safeWithFinding = await DocAsync(Result([AssetWithSafety("a", QuantumSafety.Safe)], [Finding("a"), Finding("a")]));
        var unsafeWithoutAssetOfTheFinding = await DocAsync(Result([AssetWithSafety("a", QuantumSafety.Safe)], [Finding("ghost")]));

        AssertContains(unsafeWithoutFinding, Tile("Quantum-safe assets", "0 of 1", "1 not quantum-safe"));
        AssertContains(unsafeWithoutFinding, Tile("Findings", "0"));
        AssertContains(safeWithFinding, Tile("Quantum-safe assets", "1 of 1"));
        AssertContains(safeWithFinding, Tile("Findings", "2"));
        AssertContains(unsafeWithoutAssetOfTheFinding, Tile("Quantum-safe assets", "1 of 1"));
    }

    [Fact]
    public async Task The_numbers_of_the_verdict_tile_have_no_group_separator_under_any_culture()
    {
        var assets = Enumerable.Range(0, 1234).Select(i => AssetWithSafety("a" + i, i < 1000 ? QuantumSafety.Safe : QuantumSafety.Vulnerable)).ToArray();
        string document;
        using (Culture("de-DE"))
        {
            document = await DocAsync(Result(assets));
        }

        AssertContains(document, Tile("Quantum-safe assets", "1000 of 1234", "234 not quantum-safe"));
    }

    [Theory]
    [InlineData(0, 0, "0", "0 resources, 0 targets")]
    [InlineData(1, 1, "2", "1 resource, 1 target")]
    [InlineData(1, 0, "1", "1 resource, 0 targets")]
    [InlineData(0, 2, "2", "0 resources, 2 targets")]
    public async Task The_tile_of_what_was_not_read_adds_the_skipped_resources_and_the_unresolved_targets(int skipped, int unresolved, string sum, string note)
    {
        var result = Result(
            skipped: [.. Enumerable.Range(0, skipped).Select(i => Skipped("/s/" + i))],
            unresolved: [.. Enumerable.Range(0, unresolved).Select(_ => Unresolved())]);

        var document = await DocAsync(result);

        AssertContains(document, "<div class=\"tile\"><dt>Not read</dt><dd class=\"tv\">" + sum + "</dd><dd>" + note + "</dd></div>\n");
    }

    // ------------------------------------------------------------------------------------------------------ no findings

    [Fact]
    public async Task A_result_without_findings_says_so_and_has_no_overview_no_filters_no_table_and_no_rules()
    {
        var document = await DocAsync(Result([Asset("a")]));

        AssertContains(document, Lines(
            "<section aria-labelledby=\"h-findings\">",
            "<h2 id=\"h-findings\">Findings</h2>",
            "<p class=\"lead\">No findings.</p>",
            "</section>"));
        foreach (var absent in new[] { "h-overview", "id=\"filters\"", "id=\"findings\"", "id=\"none\"", "h-rules", "class=\"rule\"", "class=\"cards\"", "<tbody data-p" })
        {
            Assert.DoesNotContain(absent, document, StringComparison.Ordinal);
        }

        AssertContains(document, "<h2 id=\"h-read\">How to read this report</h2>");
        AssertContains(document, "<script>" + Script + "</script>\n</body>\n</html>\n");
        AssertContains(document, "<style>" + Style + "</style>\n");
        AssertContains(document, "script-src 'sha256-");
    }

    // ------------------------------------------------------------------------------------------------------ findings table

    [Fact]
    public async Task The_lead_of_the_table_counts_the_findings()
    {
        var one = await DocAsync(Result([Asset("a")], [Finding("a")]));
        var two = await DocAsync(Result([Asset("a")], [Finding("a"), Finding("a")]));

        AssertContains(one, "<p class=\"lead\">1 finding. The line under each finding names its resource: open it to see how the score was built.</p>\n");
        AssertContains(two, "<p class=\"lead\">2 findings, highest-ranked first. The line under each finding names its resource: open it to see how the score was built.</p>\n");
    }

    [Theory]
    [InlineData(0, "p0", "Info")]
    [InlineData(1, "p1", "Low")]
    [InlineData(2, "p2", "Medium")]
    [InlineData(3, "p3", "High")]
    [InlineData(4, "p4", "Critical")]
    [InlineData(5, "px", "5")]
    [InlineData(-1, "px", "-1")]
    [InlineData(int.MaxValue, "px", "2147483647")]
    [InlineData(int.MinValue, "px", "-2147483648")]
    public async Task A_row_shows_its_number_the_swatch_and_the_name_of_the_priority_and_the_score(int priority, string swatch, string name)
    {
        var finding = Finding("a", score: 61) with { Priority = (FindingPriority)priority };

        var document = await DocAsync(Result([AssetWithCertificate()], [finding, finding, finding]));

        AssertContains(document, "<tr><td class=\"n\">3</td><td><span class=\"sw " + swatch + "\"></span>" + name + "</td><td class=\"n\">61</td><td class=\"id\"><bdi>QDAY1001</bdi></td>");
        AssertContains(document, "<tr><td class=\"n\">1</td><td><span class=\"sw " + swatch + "\"></span>");
    }

    [Fact]
    public async Task A_row_shows_the_rule_the_asset_the_algorithm_and_the_exposure()
    {
        var finding = Finding("a", "QDAY1002", 55) with { Exposure = ExposureType.Confidentiality };

        var document = await DocAsync(Result([AssetWithCertificate()], [finding]));

        AssertContains(document, "<td class=\"id\"><bdi>QDAY1002</bdi></td><td><bdi>cert</bdi></td><td><bdi>RSA-2048</bdi></td><td>Confidentiality</td></tr>\n<tr class=\"more\"><td></td><td colspan=\"6\">");
    }

    [Fact]
    public async Task A_row_has_a_dash_for_the_asset_when_the_asset_is_missing()
    {
        var result = Result([Asset("a", "plain"), AssetWithCertificate() with { Id = "c" }], [Finding("ghost"), Finding("a"), Finding("c")]);

        var document = await DocAsync(result);

        AssertContains(document, "<td class=\"id\"><bdi>QDAY1001</bdi></td><td>-</td><td><bdi>RSA-2048</bdi></td><td>Authentication</td></tr>\n<tr class=\"more\">");
        AssertContains(document, "<td class=\"id\"><bdi>QDAY1001</bdi></td><td><bdi>plain</bdi></td><td><bdi>RSA-2048</bdi></td><td>Authentication</td></tr>\n<tr class=\"more\">");
        AssertContains(document, "<td class=\"id\"><bdi>QDAY1001</bdi></td><td><bdi>cert</bdi></td><td><bdi>RSA-2048</bdi></td><td>Authentication</td></tr>\n<tr class=\"more\">");
    }

    [Theory]
    [InlineData(0, "Unknown")]
    [InlineData(1, "Authentication")]
    [InlineData(2, "Confidentiality")]
    [InlineData(3, "3")]
    [InlineData(-1, "-1")]
    public async Task The_exposure_of_a_row_is_its_label_or_its_number(int exposure, string label)
    {
        var document = await DocAsync(Result([AssetWithCertificate()], [Finding("a") with { Exposure = (ExposureType)exposure }]));

        AssertContains(document, "<td><bdi>RSA-2048</bdi></td><td>" + label + "</td></tr>\n");
    }

    [Theory]
    [InlineData(2035, 6, 7, 1, 5, "2035-06-06")]
    [InlineData(2035, 6, 7, 23, -12, "2035-06-08")]
    [InlineData(4, 1, 2, 0, 0, "0004-01-02")]
    public async Task The_day_a_certificate_ends_in_its_details_is_the_utc_day(int year, int month, int day, int hour, int offsetHours, string expected)
    {
        var notAfter = new DateTimeOffset(year, month, day, hour, 0, 0, TimeSpan.FromHours(offsetHours));
        var asset = Asset("a", "cert", Certificate(notAfter: notAfter));

        var document = await DocAsync(Result([asset], [Finding("a")]));

        AssertContains(document, "<dt>Valid</dt><dd>2025-01-02 to " + expected);
    }

    [Fact]
    public async Task Certificates_that_expire_in_different_years_give_no_chart_about_expiry_and_no_column_of_the_day_they_end()
    {
        var assets = new[]
        {
            Asset("a", "one", Certificate(notAfter: new DateTimeOffset(2031, 6, 7, 0, 0, 0, TimeSpan.Zero))),
            Asset("b", "two", Certificate(notAfter: new DateTimeOffset(2033, 1, 2, 0, 0, 0, TimeSpan.Zero))),
            Asset("c", "three", Certificate(notAfter: new DateTimeOffset(2041, 12, 31, 0, 0, 0, TimeSpan.Zero))),
        };

        var document = await DocAsync(Result(assets, [Finding("a"), Finding("b"), Finding("c")]));

        var captions = document.Split("<figcaption>").Skip(1).Select(part => part[..part.IndexOf("</figcaption>", StringComparison.Ordinal)]).ToArray();
        Assert.Equal(["Findings by priority", "Findings by algorithm"], captions);
        Assert.All(captions, caption => Assert.DoesNotContain("expire", caption, StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain("Valid until", document, StringComparison.Ordinal);
        AssertContains(document, "<th scope=\"col\" data-sort=\"t\">Exposure</th></tr></thead>\n");
        Assert.Equal(7, Count(Between(document, "<table id=\"findings\"", "</thead>"), "<th "));
        Assert.Equal(3, Count(document, "<dt>Valid</dt>"));
        AssertContains(document, "<dt>Valid</dt><dd>2025-01-02 to 2041-12-31");
    }

    [Fact]
    public async Task The_data_attributes_of_a_finding_hold_the_numbers_of_priority_exposure_and_who_can_fix_it()
    {
        var plain = Finding("a") with { Priority = FindingPriority.Critical, Exposure = ExposureType.Confidentiality, Remediability = Remediability.ProviderControlled };
        var outside = Finding("a") with { Priority = (FindingPriority)77, Exposure = (ExposureType)(-3), Remediability = (Remediability)9 };

        var document = await DocAsync(Result([Asset("a")], [plain, outside]));

        AssertContains(document, "<tbody data-p=\"4\" data-e=\"2\" data-r=\"2\">\n");
        AssertContains(document, "<tbody data-p=\"77\" data-e=\"-3\" data-r=\"9\">\n");
    }

    [Fact]
    public async Task The_resource_line_is_the_resource_id_of_the_asset()
    {
        var document = await DocAsync(Result([Asset("a")], [Finding("a")]));

        AssertContains(document, "<details><summary><span class=\"vh\">Resource </span><bdi>/res/a</bdi></summary>\n");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public async Task The_resource_line_is_the_asset_id_when_the_resource_id_is_null_or_empty(string? resourceId)
    {
        var asset = Asset("asset-1") with { Location = Asset("asset-1").Location with { ResourceId = resourceId! } };

        var document = await DocAsync(Result([asset], [Finding("asset-1")]));

        AssertContains(document, "<details><summary><span class=\"vh\">Resource </span><bdi>asset-1</bdi></summary>\n");
    }

    [Fact]
    public async Task The_resource_line_is_the_asset_id_of_the_finding_when_the_asset_is_missing()
    {
        var document = await DocAsync(Result([Asset("a")], [Finding("ghost-1")]));

        AssertContains(document, "<details><summary><span class=\"vh\">Resource </span><bdi>ghost-1</bdi></summary>\n");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public async Task The_resource_line_is_a_dash_when_the_asset_is_missing_and_the_asset_id_of_the_finding_is_null_or_empty(string? assetId)
    {
        var document = await DocAsync(Result([Asset("a")], [Finding(assetId!)]));

        AssertContains(document, "<details><summary><span class=\"vh\">Resource </span>-</summary>\n");
    }

    // ------------------------------------------------------------------------------------------------------ details

    [Fact]
    public async Task The_details_start_with_the_title_and_the_description()
    {
        var document = await DocAsync(Result([Asset("a")], [Finding("a", title: "The title") with { Description = "The description" }]));

        AssertContains(document, Lines(
            "<div class=\"detail\">",
            "<p class=\"ft\"><bdi>The title</bdi></p>",
            "<p><bdi>The description</bdi></p>",
            "<dl class=\"kv\">"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public async Task A_null_or_an_empty_description_has_no_paragraph(string? description)
    {
        var document = await DocAsync(Result([Asset("a")], [Finding("a", title: "The title") with { Description = description! }]));

        AssertContains(document, Lines(
            "<div class=\"detail\">",
            "<p class=\"ft\"><bdi>The title</bdi></p>",
            "<dl class=\"kv\">"));
    }

    [Fact]
    public async Task A_description_of_one_space_is_written()
    {
        var document = await DocAsync(Result([Asset("a")], [Finding("a", title: "The title") with { Description = " " }]));

        AssertContains(document, "<p class=\"ft\"><bdi>The title</bdi></p>\n<p><bdi> </bdi></p>\n<dl class=\"kv\">\n");
    }

    [Fact]
    public async Task The_details_name_the_algorithm_the_role_the_quantum_safety_and_who_can_fix_it()
    {
        var finding = Finding("a") with { Safety = QuantumSafety.Weakened, Remediability = Remediability.ProviderControlled };
        finding = finding with { Algorithm = finding.Algorithm with { Role = AlgorithmRole.KeyExchange } };

        var document = await DocAsync(Result([Asset("a")], [finding]));

        AssertContains(document, Lines(
            "<dl class=\"kv\">",
            "<div><dt>Algorithm</dt><dd><bdi>RSA-2048</bdi></dd></div>",
            "<div><dt>Used as</dt><dd>Key exchange</dd></div>",
            "<div><dt>Quantum safety</dt><dd>Weakened</dd></div>",
            "<div><dt>Who can fix it</dt><dd>Provider-controlled</dd></div>"));
    }

    [Theory]
    [InlineData(0, "Unknown")]
    [InlineData(1, "Public key")]
    [InlineData(2, "Signature")]
    [InlineData(3, "Key exchange")]
    [InlineData(4, "Encryption")]
    [InlineData(5, "Key wrap")]
    [InlineData(6, "Integrity")]
    [InlineData(7, "7")]
    [InlineData(-1, "-1")]
    public async Task The_role_has_a_label_for_every_value_and_a_number_outside_the_enum(int role, string label)
    {
        var finding = Finding("a");
        finding = finding with { Algorithm = finding.Algorithm with { Role = (AlgorithmRole)role } };

        var document = await DocAsync(Result([Asset("a")], [finding]));

        AssertContains(document, "<div><dt>Used as</dt><dd>" + label + "</dd></div>\n");
    }

    [Theory]
    [InlineData(0, "Unknown")]
    [InlineData(1, "Vulnerable")]
    [InlineData(2, "Weakened")]
    [InlineData(3, "Transitional")]
    [InlineData(4, "Safe")]
    [InlineData(5, "5")]
    [InlineData(-2, "-2")]
    public async Task The_quantum_safety_has_a_label_for_every_value_and_a_number_outside_the_enum(int safety, string label)
    {
        var document = await DocAsync(Result([Asset("a")], [Finding("a") with { Safety = (QuantumSafety)safety }]));

        AssertContains(document, "<div><dt>Quantum safety</dt><dd>" + label + "</dd></div>\n");
    }

    [Theory]
    [InlineData(0, "Unknown")]
    [InlineData(1, "Customer-controlled")]
    [InlineData(2, "Provider-controlled")]
    [InlineData(3, "3")]
    [InlineData(-5, "-5")]
    public async Task Who_can_fix_it_has_a_label_for_every_value_and_a_number_outside_the_enum(int remediability, string label)
    {
        var document = await DocAsync(Result([Asset("a")], [Finding("a") with { Remediability = (Remediability)remediability }]));

        AssertContains(document, "<div><dt>Who can fix it</dt><dd>" + label + "</dd></div>\n");
    }

    [Fact]
    public async Task The_resource_type_is_in_the_details_only_with_an_asset_and_the_certificate_rows_only_with_a_certificate()
    {
        var document = await DocAsync(Result([Asset("plain"), AssetWithCertificate()], [Finding("ghost"), Finding("plain"), Finding("a")]));

        var details = document.Split("<div class=\"detail\">\n");
        Assert.Equal(4, details.Length);
        Assert.DoesNotContain("<dt>Resource type</dt>", details[1], StringComparison.Ordinal);
        AssertContains(details[2], "<div><dt>Resource type</dt><dd><bdi>Microsoft.KeyVault/vaults/certificates</bdi></dd></div>\n</dl>\n");
        Assert.DoesNotContain("<dt>Subject</dt>", details[2], StringComparison.Ordinal);
        AssertContains(details[3], "<div><dt>Resource type</dt>");
        AssertContains(details[3], "<div><dt>Subject</dt>");
        Assert.Equal(1, Count(document, "<dt>Subject</dt>"));
        Assert.Equal(1, Count(document, "<dt>Issuer</dt>"));
        Assert.Equal(1, Count(document, "<dt>Valid</dt>"));
        Assert.Equal(1, Count(document, "<dt>SHA-256 thumbprint</dt>"));
        Assert.Equal(2, Count(document, "<dt>Resource type</dt>"));
    }

    [Fact]
    public async Task The_certificate_rows_hold_the_subject_the_issuer_the_validity_and_the_thumbprint()
    {
        var document = await DocAsync(Result([AssetWithCertificate()], [Finding("a")]));

        AssertContains(document, Lines(
            "<div><dt>Subject</dt><dd><bdi>CN=host</bdi></dd></div>",
            "<div><dt>Issuer</dt><dd><bdi>CN=issuer</bdi></dd></div>",
            "<div><dt>Valid</dt><dd>2025-01-02 to 2035-06-07, certificate authority</dd></div>",
            "<div><dt>SHA-256 thumbprint</dt><dd class=\"id\"><bdi>AABB</bdi></dd></div>"));
    }

    [Fact]
    public async Task The_certificate_authority_is_named_only_for_a_certificate_authority_and_the_validity_is_in_utc()
    {
        var notBefore = new DateTimeOffset(2025, 1, 1, 0, 30, 0, TimeSpan.FromHours(2));
        var notAfter = new DateTimeOffset(2035, 6, 7, 23, 30, 0, TimeSpan.FromHours(-2));
        var certificate = Certificate(notBefore: notBefore, notAfter: notAfter) with { IsCertificateAuthority = false };

        var document = await DocAsync(Result([Asset("a", "cert", certificate)], [Finding("a")]));

        AssertContains(document, "<div><dt>Valid</dt><dd>2024-12-31 to 2035-06-08</dd></div>\n");
        Assert.DoesNotContain("certificate authority</dd>", document, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_factors_are_a_table_with_their_points_and_the_points_may_be_negative()
    {
        var finding = Finding("a") with
        {
            Factors =
            [
                new ScoreFactor { Name = "VulnerableAlgorithm", Points = 40, Reason = "RSA is quantum-vulnerable" },
                new ScoreFactor { Name = "Expired", Points = -30, Reason = "The certificate has expired" },
            ],
        };

        var document = await DocAsync(Result([Asset("a")], [finding]));

        AssertContains(document, Lines(
            "<table class=\"grid c3\">",
            "<thead><tr><th scope=\"col\" class=\"n\">Points</th><th scope=\"col\">Factor</th><th scope=\"col\">Why</th></tr></thead>",
            "<tbody>",
            "<tr><td class=\"n\">40</td><td><bdi>VulnerableAlgorithm</bdi></td><td><bdi>RSA is quantum-vulnerable</bdi></td></tr>",
            "<tr><td class=\"n\">-30</td><td><bdi>Expired</bdi></td><td><bdi>The certificate has expired</bdi></td></tr>",
            "</tbody>",
            "</table>"));
    }

    [Fact]
    public async Task A_finding_without_factors_has_no_factor_table()
    {
        var document = await DocAsync(Result([Asset("a")], [Finding("a")]));

        Assert.DoesNotContain("class=\"grid c3\"", document, StringComparison.Ordinal);
        Assert.DoesNotContain("<th scope=\"col\">Why</th>", document, StringComparison.Ordinal);
    }

    [Fact]
    public async Task What_to_do_links_to_the_section_of_the_rule_when_the_rule_is_in_the_catalog()
    {
        var document = await DocAsync(Result([Asset("a")], [Finding("a", "QDAY2002")]));

        AssertContains(document, "<p>What to do: see <a href=\"#rule-QDAY2002\">Weakened algorithm</a>.</p>\n</div>\n</details></td></tr>\n");
        AssertContains(document, "<div class=\"rule\" id=\"rule-QDAY2002\">\n");
    }

    [Theory]
    [InlineData("QDAY1009")]
    [InlineData("qday1001")]
    [InlineData("QDAY1001 ")]
    [InlineData("")]
    [InlineData(null)]
    public async Task What_to_do_is_left_out_when_the_rule_is_not_in_the_catalog(string? ruleId)
    {
        var document = await DocAsync(Result([Asset("a")], [Finding("a", ruleId!)]));

        Assert.DoesNotContain("What to do: see", document, StringComparison.Ordinal);
        Assert.DoesNotContain("href=\"#rule-", document, StringComparison.Ordinal);
    }

    // ------------------------------------------------------------------------------------------------------ not read, not resolved, scopes

    [Fact]
    public async Task Not_read_not_resolved_and_scopes_are_left_out_when_their_lists_are_empty()
    {
        var document = await DocAsync(Result([Asset("a")], [Finding("a")]));

        foreach (var absent in new[] { "id=\"not-read\"", "id=\"not-resolved\"", "id=\"scopes\"", "h-not-read", "h-not-resolved", "h-scopes" })
        {
            Assert.DoesNotContain(absent, document, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Not_read_has_a_row_for_every_skipped_resource()
    {
        var document = await DocAsync(Result(skipped: [Skipped("/skipped/1"), Skipped("/skipped/2", null) with { Reason = SkipReason.Unreachable }]));

        AssertContains(document, Lines(
            "<section id=\"not-read\" aria-labelledby=\"h-not-read\">",
            "<h2 id=\"h-not-read\">Not read</h2>",
            "<p class=\"lead\">These resources could not be read. What they hold is not in the results.</p>",
            "<div class=\"panel wide\">",
            "<table class=\"grid c4\">",
            "<thead><tr><th scope=\"col\">Reason</th><th scope=\"col\">Error code</th><th scope=\"col\">Resource type</th><th scope=\"col\">Resource</th></tr></thead>",
            "<tbody>",
            "<tr><td>Forbidden</td><td><bdi>AuthorizationFailed</bdi></td><td><bdi>Microsoft.KeyVault/vaults</bdi></td><td><bdi>/skipped/1</bdi></td></tr>",
            "<tr><td>Unreachable</td><td>-</td><td><bdi>Microsoft.KeyVault/vaults</bdi></td><td><bdi>/skipped/2</bdi></td></tr>",
            "</tbody>",
            "</table>",
            "</div>",
            "</section>"));
    }

    [Fact]
    public async Task Not_resolved_has_a_row_for_every_unresolved_target()
    {
        var document = await DocAsync(Result(unresolved: [Unresolved(), Unresolved() with { Id = "sub-2", ErrorCode = null, Reason = SkipReason.TenantMismatch }]));

        AssertContains(document, Lines(
            "<section id=\"not-resolved\" aria-labelledby=\"h-not-resolved\">",
            "<h2 id=\"h-not-resolved\">Not resolved</h2>",
            "<p class=\"lead\">These targets of the scan could not be resolved, so nothing under them was read.</p>",
            "<div class=\"panel wide\">",
            "<table class=\"grid c4\">",
            "<thead><tr><th scope=\"col\">Reason</th><th scope=\"col\">Error code</th><th scope=\"col\">Kind</th><th scope=\"col\">Target</th></tr></thead>",
            "<tbody>",
            "<tr><td>Not found</td><td><bdi>SubscriptionNotFound</bdi></td><td><bdi>subscription</bdi></td><td><bdi>sub-1</bdi></td></tr>",
            "<tr><td>Tenant mismatch</td><td>-</td><td><bdi>subscription</bdi></td><td><bdi>sub-2</bdi></td></tr>",
            "</tbody>",
            "</table>",
            "</div>",
            "</section>"));
    }

    [Theory]
    [InlineData(0, "Unknown")]
    [InlineData(1, "Forbidden")]
    [InlineData(2, "Authentication failed")]
    [InlineData(3, "Tenant mismatch")]
    [InlineData(4, "Network denied")]
    [InlineData(5, "Unreachable")]
    [InlineData(6, "Throttled")]
    [InlineData(7, "Not found")]
    [InlineData(8, "Unsupported")]
    [InlineData(9, "Error")]
    [InlineData(10, "10")]
    [InlineData(-1, "-1")]
    public async Task The_reason_has_a_label_for_every_value_and_a_number_outside_the_enum(int reason, string label)
    {
        var result = Result(skipped: [Skipped() with { Reason = (SkipReason)reason }], unresolved: [Unresolved() with { Reason = (SkipReason)reason }]);

        var document = await DocAsync(result);

        AssertContains(document, "<tr><td>" + label + "</td><td><bdi>AuthorizationFailed</bdi></td>");
        AssertContains(document, "<tr><td>" + label + "</td><td><bdi>SubscriptionNotFound</bdi></td>");
    }

    [Fact]
    public async Task Scopes_has_a_row_for_every_outcome_and_no_column_of_error_codes_when_none_has_one()
    {
        var scopes = new[] { JsonTestSupport.Outcome(), JsonTestSupport.Outcome(ScopeStatus.Partial, MarkdownTestSupport.Scope("sub-2", "Staging"), errorCode: string.Empty) };

        var document = await DocAsync(Result() with { Scopes = scopes });

        AssertContains(document, Lines(
            "<section id=\"scopes\" aria-labelledby=\"h-scopes\">",
            "<h2 id=\"h-scopes\">Scopes</h2>",
            "<div class=\"panel wide\">",
            "<table class=\"grid c7\">",
            "<thead><tr><th scope=\"col\">Scope</th><th scope=\"col\">Kind</th><th scope=\"col\">Analyzer</th><th scope=\"col\">Status</th><th scope=\"col\" class=\"n\">Examined</th><th scope=\"col\" class=\"n\">Skipped</th><th scope=\"col\" class=\"n\">Assets</th></tr></thead>",
            "<tbody>",
            "<tr><td><bdi>Production</bdi></td><td><bdi>subscription</bdi></td><td><bdi>azure.keyvault.certificates</bdi></td><td>Completed</td><td class=\"n\">12</td><td class=\"n\">1</td><td class=\"n\">2</td></tr>",
            "<tr><td><bdi>Staging</bdi></td><td><bdi>subscription</bdi></td><td><bdi>azure.keyvault.certificates</bdi></td><td>Partial</td><td class=\"n\">12</td><td class=\"n\">1</td><td class=\"n\">2</td></tr>",
            "</tbody>",
            "</table>",
            "</div>",
            "</section>"));
        Assert.DoesNotContain("Error code", document, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Scopes_has_a_column_of_error_codes_when_one_outcome_has_a_code_and_a_dash_for_the_others()
    {
        var scopes = new[] { JsonTestSupport.Outcome(ScopeStatus.Failed, errorCode: "Boom"), JsonTestSupport.Outcome(ScopeStatus.Completed, MarkdownTestSupport.Scope("sub-2", "Staging")) };

        var document = await DocAsync(Result() with { Scopes = scopes });

        AssertContains(document, "<table class=\"grid c8\">\n<thead><tr><th scope=\"col\">Scope</th><th scope=\"col\">Kind</th><th scope=\"col\">Analyzer</th><th scope=\"col\">Status</th><th scope=\"col\">Error code</th><th scope=\"col\" class=\"n\">Examined</th>");
        AssertContains(document, "<td>Failed</td><td><bdi>Boom</bdi></td><td class=\"n\">12</td>");
        AssertContains(document, "<td>Completed</td><td>-</td><td class=\"n\">12</td>");
        Assert.DoesNotContain("grid c7", document, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("\t\u2003\n")]
    [InlineData("\u00A0")]
    [InlineData("\u3000")]
    public async Task A_scope_is_named_by_its_id_when_its_display_name_is_null_empty_or_white_space(string? displayName)
    {
        var document = await DocAsync(Result() with { Scopes = [JsonTestSupport.Outcome(scope: MarkdownTestSupport.Scope("sub-9", displayName))] });

        AssertContains(document, "<tr><td><bdi>sub-9</bdi></td><td><bdi>subscription</bdi></td>");
    }

    [Theory]
    [InlineData("\u200B")]
    [InlineData("x")]
    [InlineData(" x ")]
    public async Task A_scope_is_named_by_its_display_name_when_that_is_not_white_space(string displayName)
    {
        var document = await DocAsync(Result() with { Scopes = [JsonTestSupport.Outcome(scope: MarkdownTestSupport.Scope("sub-9", displayName))] });

        AssertContains(document, "<tr><td><bdi>" + ReportText.Visible(displayName) + "</bdi></td><td><bdi>subscription</bdi></td>");
        Assert.DoesNotContain("sub-9", document, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(0, "Unknown")]
    [InlineData(1, "Completed")]
    [InlineData(2, "Partial")]
    [InlineData(3, "Failed")]
    [InlineData(4, "4")]
    [InlineData(-8, "-8")]
    public async Task The_status_of_a_scope_has_a_label_for_every_value_and_a_number_outside_the_enum(int status, string label)
    {
        var document = await DocAsync(Result() with { Scopes = [JsonTestSupport.Outcome((ScopeStatus)status)] });

        AssertContains(document, "<td><bdi>azure.keyvault.certificates</bdi></td><td>" + label + "</td><td class=\"n\">12</td>");
    }

    [Fact]
    public async Task The_counts_of_a_scope_may_be_negative_or_very_large()
    {
        var outcome = JsonTestSupport.Outcome() with { ResourcesExamined = int.MaxValue, ResourcesSkipped = int.MinValue, AssetsFound = -1 };

        var document = await DocAsync(Result() with { Scopes = [outcome] });

        AssertContains(document, "<td>Completed</td><td class=\"n\">2147483647</td><td class=\"n\">-2147483648</td><td class=\"n\">-1</td></tr>\n");
    }

    // ------------------------------------------------------------------------------------------------------ rules

    private static List<string> RuleIds(string document)
    {
        const string Start = "<div class=\"rule\" id=\"rule-";
        var ids = new List<string>();
        for (var at = document.IndexOf(Start, StringComparison.Ordinal); at >= 0; at = document.IndexOf(Start, at + 1, StringComparison.Ordinal))
        {
            ids.Add(document.Substring(at + Start.Length, 8));
        }

        return ids;
    }

    [Fact]
    public async Task The_rules_that_are_explained_are_the_rules_that_occur_in_the_order_of_the_catalog()
    {
        var document = await DocAsync(Result([Asset("a")], [Finding("a", "QDAY2004"), Finding("a", "QDAY1002"), Finding("a", "QDAY2004"), Finding("a", "QDAY1001"), Finding("a", "QDAY2002")]));

        Assert.Equal(["QDAY1001", "QDAY1002", "QDAY2002", "QDAY2004"], RuleIds(document));
    }

    [Fact]
    public async Task A_finding_with_a_rule_id_that_is_not_in_the_catalog_adds_no_rule()
    {
        var document = await DocAsync(Result([Asset("a")], [Finding("a", "QDAY1009"), Finding("a", "qday1001"), Finding("a", string.Empty), Finding("a", "QDAY2001")]));

        Assert.Equal(["QDAY2001"], RuleIds(document));
    }

    [Fact]
    public async Task Without_a_rule_of_the_catalog_there_is_no_section_of_rules()
    {
        var document = await DocAsync(Result([Asset("a")], [Finding("a", "QDAY1009")]));

        Assert.DoesNotContain("h-rules", document, StringComparison.Ordinal);
        Assert.DoesNotContain("What the findings mean", document, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_texts_of_a_rule_are_the_texts_of_the_catalog()
    {
        var findings = FindingRules.All.Select(rule => Finding("a", rule.Id)).ToList();

        var document = await DocAsync(Result([Asset("a")], findings));

        Assert.Equal([.. FindingRules.All.Select(rule => rule.Id)], RuleIds(document));
        AssertContains(document, "<section aria-labelledby=\"h-rules\">\n<h2 id=\"h-rules\">What the findings mean</h2>\n<div class=\"rules\">\n");
        foreach (var rule in FindingRules.All)
        {
            AssertContains(document, Lines(
                "<div class=\"rule\" id=\"rule-" + rule.Id + "\">",
                "<h3>" + Escape(rule.Title) + " <span class=\"id\">" + rule.Id + "</span></h3>",
                "<p>" + Escape(rule.Description) + "</p>",
                "<p><strong>What to do.</strong> " + Escape(rule.Guidance) + "</p>",
                "</div>"));
            AssertContains(document, "<p>What to do: see <a href=\"#rule-" + rule.Id + "\">" + Escape(rule.Title) + "</a>.</p>\n");
        }

        AssertContains(document, "<h3>Quantum-vulnerable certificate key <span class=\"id\">QDAY1001</span></h3>\n");
    }

    // ------------------------------------------------------------------------------------------------------ how to read this report

    [Fact]
    public async Task How_to_read_gives_the_points_and_the_thresholds_of_the_weights_of_the_scan()
    {
        var weights = new ScoringWeights
        {
            VulnerableAlgorithm = 41,
            UnknownAlgorithm = -22,
            WeakenedAlgorithm = 13,
            TransitionalAlgorithm = 0,
            ConfidentialityExposure = 37,
            AuthenticationExposure = 11,
            CertificateAuthority = 16,
            ValidBeyondHorizon = 17,
            Expired = -31,
            HorizonYear = 2034,
            CriticalThreshold = 91,
            HighThreshold = 71,
            MediumThreshold = 51,
            LowThreshold = 11,
        };

        var document = await DocAsync(Result() with { Weights = weights });

        AssertContains(document, Lines(
            "<tbody>",
            "<tr><td>Quantum-vulnerable algorithm</td><td class=\"n\">41</td></tr>",
            "<tr><td>Unrecognised algorithm</td><td class=\"n\">-22</td></tr>",
            "<tr><td>Weakened algorithm</td><td class=\"n\">13</td></tr>",
            "<tr><td>Hybrid algorithm</td><td class=\"n\">0</td></tr>",
            "<tr><td>Confidentiality exposure</td><td class=\"n\">37</td></tr>",
            "<tr><td>Authentication exposure</td><td class=\"n\">11</td></tr>",
            "<tr><td>Certificate authority</td><td class=\"n\">16</td></tr>",
            "<tr><td>Valid beyond 2034</td><td class=\"n\">17</td></tr>",
            "<tr><td>Expired</td><td class=\"n\">-31</td></tr>",
            "</tbody>"));
        AssertContains(document, "<p class=\"prose\">Priorities start at these scores: critical 91, high 71, medium 51, low 11.</p>\n");
    }

    [Fact]
    public async Task How_to_read_is_written_with_the_default_weights_and_the_apostrophe_of_the_text_is_an_entity()
    {
        var document = await DocAsync(Result());

        AssertContains(document, "<p class=\"prose\">A finding&#39;s score is the sum of its factors, kept between 0 and 100. This scan used these points:</p>\n");
        AssertContains(document, "<tr><td>Valid beyond 2030</td><td class=\"n\">15</td></tr>\n<tr><td>Expired</td><td class=\"n\">-30</td></tr>\n");
        AssertContains(document, "<p class=\"prose\">Priorities start at these scores: critical 80, high 60, medium 40, low 20.</p>\n</section>\n</main>\n");
    }
}

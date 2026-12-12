// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using QDay.Core.Algorithms;
using QDay.Core.Model;

namespace QDay.Reporting.Tests;

/// <summary>The dated milestones in every report: the executive summary of the reports for people and the fields of the reports for programs.</summary>
public class MilestoneReportTests
{
    // cert-1: RSA key, SHA-1 signature: all five milestones but the key establishment one. key-1: RSA key that wraps. key-2: ML-DSA. key-3: an algorithm that is not recognised.
    private static ScanReport Report()
    {
        var cert = CycloneDxTestSupport.CertificateAsset("cert-1", AlgorithmCatalog.Rsa(2048), AlgorithmCatalog.FromSignatureOid("1.2.840.113549.1.1.5"));
        var wrap = CycloneDxTestSupport.AssetOf("key-1", CryptoAssetKind.Key, CycloneDxTestSupport.Use(AlgorithmCatalog.Rsa(3072), AlgorithmRole.KeyWrap));
        AlgorithmCatalog.TryGetByName("ML-DSA-65", out var mlDsa);
        var safe = CycloneDxTestSupport.AssetOf("key-2", CryptoAssetKind.Key, CycloneDxTestSupport.Use(mlDsa!, AlgorithmRole.Signature));
        var unknown = CycloneDxTestSupport.AssetOf("key-3", CryptoAssetKind.Key, CycloneDxTestSupport.Use(AlgorithmCatalog.FromPublicKeyOid("1.2.3.4.5"), AlgorithmRole.Unknown));
        var result = CsvTestSupport.Result(
            [cert, wrap, safe, unknown],
            [CsvTestSupport.Finding("cert-1"), CsvTestSupport.Finding("key-1", "QDAY2001", 70), CsvTestSupport.Finding("key-2", "QDAY2001", 10)]);
        return new ScanReport(result, "1.2.3");
    }

    private static readonly string[] MilestoneRows =
    [
        "| 2030-12-31 | SHA-1 and 224-bit hashes disallowed after 2030 | Systems that follow NIST standards (US federal systems and FIPS-validated modules) | 1 |",
        "| 2030-12-31 | Quantum-vulnerable public-key algorithms deprecated after 2030 | Systems that follow NIST standards (US federal systems and FIPS-validated modules) | 2 |",
        "| 2030-12-31 | Post-quantum key establishment by 2030-12-31 | US federal high value assets and high-impact systems | 1 |",
        "| 2031-12-31 | Post-quantum digital signatures by 2031-12-31 | US federal high value assets and high-impact systems | 1 |",
        "| 2035-12-31 | Quantum-vulnerable public-key algorithms disallowed after 2035 | Systems that follow NIST standards (US federal systems and FIPS-validated modules) | 2 |",
    ];

    [Fact]
    public async Task The_markdown_report_starts_with_the_executive_summary_and_counts_the_assets_of_each_milestone()
    {
        var text = await MarkdownTestSupport.WriteTextAsync(Report());

        Assert.True(text.IndexOf("# QDay report\n", StringComparison.Ordinal) < text.IndexOf("## Executive summary\n", StringComparison.Ordinal));
        Assert.True(text.IndexOf("## Executive summary\n", StringComparison.Ordinal) < text.IndexOf("## Summary\n", StringComparison.Ordinal));
        Assert.Contains("- Scan: **Complete**. Everything that was asked for was read.\n", text, StringComparison.Ordinal);
        Assert.Contains("- Assets examined: 4. Quantum-safe: 1. Not quantum-safe: 3.\n", text, StringComparison.Ordinal);
        Assert.Contains("- Migrate first, findings by priority: 0 critical, 3 high, 0 medium, 0 low, 0 informational.\n", text, StringComparison.Ordinal);
        Assert.Contains(string.Join("\n", MilestoneRows) + "\n", text, StringComparison.Ordinal);
        Assert.Contains("Assets that are not quantum-safe and have no dated milestone: 1. These use an algorithm", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_markdown_report_lists_the_sources_with_their_addresses_and_the_day_they_were_checked_and_claims_no_compliance()
    {
        var text = await MarkdownTestSupport.WriteTextAsync(Report());

        Assert.Contains("Dates as published in these sources; QDay's list was last updated 2026-12-12:\n", text, StringComparison.Ordinal);
        Assert.Contains("- NIST IR 8547 (October 2026): <https://csrc.nist.gov/pubs/ir/8547/final>\n", text, StringComparison.Ordinal);
        Assert.Contains("- Executive Order 14412 (2026-06-22): <https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks>\n", text, StringComparison.Ordinal);
        Assert.Contains("- OMB M-26-15 (2026-06-24): <https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf>\n", text, StringComparison.Ordinal);
        Assert.Contains("they are not a statement of compliance.\n", text, StringComparison.Ordinal);
        Assert.Contains("apply only to US federal high value assets and high-impact systems, not to national security systems.", text, StringComparison.Ordinal);
        Assert.Contains("Deprecated means that use of the algorithm is discouraged and carries risk; disallowed means that it may no longer be used under that standard.", text, StringComparison.Ordinal);
        Assert.Contains("so its status starts on 2031-01-01.", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_markdown_summary_of_an_incomplete_scan_says_what_could_not_be_read()
    {
        var result = Report().Result with
        {
            Status = ScanStatus.Partial,
            Skipped = [CsvTestSupport.Skipped(), CsvTestSupport.Skipped("/skipped/2")],
            UnresolvedTargets = [CsvTestSupport.Unresolved()],
        };

        var text = await MarkdownTestSupport.WriteTextAsync(new ScanReport(result, "1.2.3"));

        Assert.Contains("- Scan: **Partial**. The scan is incomplete: 2 resources could not be read and 1 target could not be resolved. What could not be read is not counted below.\n", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_summary_of_a_scan_with_a_failed_scope_and_nothing_skipped_does_not_say_that_nothing_could_not_be_read()
    {
        var result = Report().Result with
        {
            Status = ScanStatus.Partial,
            Scopes = [JsonTestSupport.Outcome(ScopeStatus.Failed, JsonTestSupport.Scope("/scope/bad"), "Boom")],
        };

        var markdown = await MarkdownTestSupport.WriteTextAsync(new ScanReport(result, "1.2.3"));
        var html = await HtmlTestSupport.WriteHtmlAsync(new ScanReport(result, "1.2.3"));

        Assert.Contains("- Scan: **Partial**. The scan is incomplete: 1 scope failed. What could not be read is not counted below.\n", markdown, StringComparison.Ordinal);
        Assert.Contains("<li>Scan: <strong>Partial</strong>. The scan is incomplete: 1 scope failed. What could not be read is not counted below.</li>", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_summary_of_a_scan_that_read_nothing_says_that_it_is_incomplete()
    {
        var result = CsvTestSupport.Result() with { Status = ScanStatus.NothingScanned };

        var text = await MarkdownTestSupport.WriteTextAsync(new ScanReport(result, "1.2.3"));

        Assert.Contains("- Scan: **Nothing scanned**. The scan is incomplete. What could not be read is not counted below.\n", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_empty_scan_has_every_milestone_with_zero_assets()
    {
        var text = await MarkdownTestSupport.WriteTextAsync(CsvTestSupport.Report(CsvTestSupport.Result()));

        Assert.Contains("- Assets examined: 0. Quantum-safe: 0. Not quantum-safe: 0.\n", text, StringComparison.Ordinal);
        Assert.Equal(5, text.Split('\n').Count(line => line.StartsWith("| 20", StringComparison.Ordinal) && line.EndsWith("| 0 |", StringComparison.Ordinal)));
        Assert.Contains("Assets that are not quantum-safe and have no dated milestone: 0.\n", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_html_report_has_the_executive_summary_before_the_tiles_with_the_same_numbers()
    {
        var html = await HtmlTestSupport.WriteHtmlAsync(Report());

        var summary = html.IndexOf("<h2 id=\"h-summary\">Executive summary</h2>", StringComparison.Ordinal);
        Assert.True(summary > html.IndexOf("</header>", StringComparison.Ordinal));
        Assert.True(summary < html.IndexOf("<dl class=\"tiles\">", StringComparison.Ordinal));
        Assert.Contains("<li>Assets examined: 4. Quantum-safe: 1. Not quantum-safe: 3.</li>", html, StringComparison.Ordinal);
        Assert.Contains("<tr><td>2030-12-31</td><td>SHA-1 and 224-bit hashes disallowed after 2030</td><td>Systems that follow NIST standards (US federal systems and FIPS-validated modules)</td><td class=\"n\">1</td></tr>", html, StringComparison.Ordinal);
        Assert.Contains("<tr><td>2031-12-31</td><td>Post-quantum digital signatures by 2031-12-31</td><td>US federal high value assets and high-impact systems</td><td class=\"n\">1</td></tr>", html, StringComparison.Ordinal);
        Assert.Contains("<tr><td>2035-12-31</td><td>Quantum-vulnerable public-key algorithms disallowed after 2035</td><td>Systems that follow NIST standards (US federal systems and FIPS-validated modules)</td><td class=\"n\">2</td></tr>", html, StringComparison.Ordinal);
        Assert.Contains("Assets that are not quantum-safe and have no dated milestone: 1. These use", html, StringComparison.Ordinal);
        Assert.Contains("<p class=\"prose\">Dates as published in these sources; QDay&#39;s list was last updated 2026-12-12:</p>", html, StringComparison.Ordinal);
        Assert.Contains("<li>NIST IR 8547 (October 2026): <span class=\"id\">https://csrc.nist.gov/pubs/ir/8547/final</span></li>", html, StringComparison.Ordinal);
        Assert.Contains("not a statement of compliance.", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_csv_row_of_a_finding_has_the_earliest_milestone_and_all_milestone_ids_and_a_safe_asset_has_none()
    {
        var rows = await CsvTestSupport.WriteRowsAsync(Report().Result);

        Assert.Equal(["earliest_milestone_id", "earliest_milestone_date", "milestone_ids"], rows[0][28..]);
        Assert.Equal(
            [
                "NIST-IR-8547-HASH-2030", "2030-12-31",
                "NIST-IR-8547-HASH-2030;NIST-IR-8547-DEPRECATED-2030;EO-14412-SIGNATURES-2031;NIST-IR-8547-DISALLOWED-2035",
            ],
            rows[1][28..]);
        Assert.Equal(
            ["NIST-IR-8547-DEPRECATED-2030", "2030-12-31", "NIST-IR-8547-DEPRECATED-2030;EO-14412-KEY-ESTABLISHMENT-2030;NIST-IR-8547-DISALLOWED-2035"],
            rows[2][28..]);
        Assert.Equal(["", "", ""], rows[3][28..]);
        Assert.All(rows, row => Assert.Equal(31, row.Length));
    }

    [Fact]
    public async Task The_sarif_result_of_a_finding_has_the_milestones_in_its_properties_and_a_safe_asset_has_none()
    {
        using var document = await SarifTestSupport.WriteAsync(Report());
        var results = SarifTestSupport.Results(document);

        var first = results[0].GetProperty("properties");
        Assert.Equal("NIST-IR-8547-HASH-2030", first.GetProperty("earliestMilestoneId").GetString());
        Assert.Equal("2030-12-31", first.GetProperty("earliestMilestoneDate").GetString());
        Assert.Equal(
            ["NIST-IR-8547-HASH-2030", "NIST-IR-8547-DEPRECATED-2030", "EO-14412-SIGNATURES-2031", "NIST-IR-8547-DISALLOWED-2035"],
            first.GetProperty("milestoneIds").EnumerateArray().Select(e => e.GetString()));
        var safe = results[2].GetProperty("properties");
        Assert.False(safe.TryGetProperty("earliestMilestoneId", out _));
        Assert.False(safe.TryGetProperty("milestoneIds", out _));

        // The level and the rank of a result come from the finding alone.
        Assert.Equal("error", results[0].GetProperty("level").GetString());
        Assert.Equal(80, results[0].GetProperty("rank").GetInt32());
        Assert.Equal("2026-12-12", SarifTestSupport.Run(document).GetProperty("properties").GetProperty("milestonesAsOf").GetString());
    }

    [Fact]
    public async Task The_cbom_metadata_says_who_every_milestone_applies_to()
    {
        using var document = await CycloneDxTestSupport.WriteAsync(Report());

        var metadata = document.RootElement.GetProperty("metadata");
        Assert.Equal(
            "US federal high value assets and high-impact systems",
            CycloneDxTestSupport.Value(metadata, "qday:milestone:EO-14412-KEY-ESTABLISHMENT-2030:scope"));
        Assert.Equal("2031-12-31", CycloneDxTestSupport.Value(metadata, "qday:milestone:EO-14412-SIGNATURES-2031:date"));
        Assert.Equal(2, CycloneDxTestSupport.Values(metadata, "qday:milestone:EO-14412-SIGNATURES-2031:source").Length);
        Assert.Equal(5, CycloneDxTestSupport.PropertyNames(metadata).Count(name => name.EndsWith(":scope", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task The_cbom_component_has_the_milestones_in_the_property_namespace_of_qday()
    {
        using var document = await CycloneDxTestSupport.WriteAsync(Report());

        var wrap = CycloneDxTestSupport.Component(document, "asset-2");
        Assert.Equal("NIST-IR-8547-DEPRECATED-2030", CycloneDxTestSupport.Value(wrap, "qday:milestone:earliest"));
        Assert.Equal("2030-12-31", CycloneDxTestSupport.Value(wrap, "qday:milestone:earliestDate"));
        Assert.Equal(
            ["NIST-IR-8547-DEPRECATED-2030", "EO-14412-KEY-ESTABLISHMENT-2030", "NIST-IR-8547-DISALLOWED-2035"],
            CycloneDxTestSupport.Values(wrap, "qday:milestone"));
        Assert.Empty(CycloneDxTestSupport.Values(CycloneDxTestSupport.Component(document, "asset-3"), "qday:milestone"));
        Assert.Equal("2026-12-12", CycloneDxTestSupport.Value(document.RootElement.GetProperty("metadata"), "qday:milestones:asOf"));
    }

    [Fact]
    public void The_milestones_change_neither_the_verdict_nor_the_findings_of_an_asset()
    {
        var report = Report();

        Assert.Equal(QuantumSafety.Vulnerable, report.Result.Assets[0].Safety);
        Assert.Equal(QuantumSafety.Safe, report.Result.Assets[2].Safety);
        Assert.Equal(QuantumSafety.Unknown, report.Result.Assets[3].Safety);
        Assert.Equal([80, 70, 10], report.Result.Findings.Select(f => f.Score));
        Assert.True(report.Result.HasFindingsAtOrAbove(FindingPriority.High));
    }
}

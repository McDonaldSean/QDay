// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using QDay.Core.Algorithms;
using QDay.Core.Model;

using static QDay.Reporting.Tests.CsvTestSupport;
using static QDay.Reporting.Tests.MarkdownTestSupport;

namespace QDay.Reporting.Tests;

public class MarkdownReportWriterTests
{
    [Fact]
    public void The_writer_names_its_format_and_file()
    {
        var writer = new MarkdownReportWriter();

        Assert.Equal("md", writer.Format);
        Assert.Equal("qday-report.md", writer.DefaultFileName);
        Assert.Equal(20, MarkdownReportWriter.TopFindingCount);
    }

    [Fact]
    public async Task The_whole_document_of_a_small_fixed_result_is_this_text()
    {
        // Every line is written out; the document is these lines, each ended by LF.
        string[] expectedLines =
        [
            "# QDay report",
            "",
            "Written by `QDay` `1.2.3`. Scan finished 2030-01-01 00:01 UTC. Status: **Partial**.",
            "",
            "> **The scan is incomplete.** 1 resource and 1 target could not be read. What could not be",
            "> read is not in the results: see \"Not read\" and \"Not resolved\" below.",
            "",
            "## Executive summary",
            "",
            "- Scan: **Partial**. The scan is incomplete: 1 resource could not be read and 1 target could not be resolved. What could not be read is not counted below.",
            "- Assets examined: 3. Quantum-safe: 1. Not quantum-safe: 2.",
            "- Migrate first, findings by priority: 1 critical, 0 high, 1 medium, 1 low, 0 informational.",
            "",
            "**Dated milestones**",
            "",
            "Each row counts the assets that a dated milestone applies to, and an asset can be counted for several. Deprecated means that use of the algorithm is discouraged and carries risk; disallowed means that it may no longer be used under that standard. A milestone that starts after 2030 has the date 2030-12-31, so its status starts on 2031-01-01. QDay does not know whether a milestone applies to you: the milestones for US federal systems apply only to US federal high value assets and high-impact systems, not to national security systems.",
            "",
            "| Date | Milestone | Applies to | Assets |",
            "| --- | --- | --- | ---: |",
            "| 2030-12-31 | SHA-1 and 224-bit hashes disallowed after 2030 | Systems that follow NIST standards (US federal systems and FIPS-validated modules) | 0 |",
            "| 2030-12-31 | Quantum-vulnerable public-key algorithms deprecated after 2030 | Systems that follow NIST standards (US federal systems and FIPS-validated modules) | 2 |",
            "| 2030-12-31 | Post-quantum key establishment by 2030-12-31 | US federal high value assets and high-impact systems | 0 |",
            "| 2031-12-31 | Post-quantum digital signatures by 2031-12-31 | US federal high value assets and high-impact systems | 2 |",
            "| 2035-12-31 | Quantum-vulnerable public-key algorithms disallowed after 2035 | Systems that follow NIST standards (US federal systems and FIPS-validated modules) | 2 |",
            "",
            "Assets that are not quantum-safe and have no dated milestone: 0.",
            "",
            "Milestones are for planning and reporting. They do not change whether an asset is quantum-safe, its findings, its score or its priority, and they are not a statement of compliance.",
            "",
            "Dates as published in these sources; QDay's list was last updated 2026-12-12:",
            "",
            "- NIST IR 8547 (October 2026): <https://csrc.nist.gov/pubs/ir/8547/final>",
            "- Executive Order 14412 (2026-06-22): <https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks>",
            "- OMB M-26-15 (2026-06-24): <https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf>",
            "",
            "## Summary",
            "",
            "- Quantum-safe assets: 1 of 3",
            "- Findings: 3 (1 critical, 0 high, 1 medium, 1 low, 0 informational)",
            "- Exposure: 1 confidentiality, 1 authentication, 1 unknown",
            "- Who can fix it: 1 customer-controlled, 1 provider-controlled, 1 unknown",
            "- Scopes scanned: 1",
            "- Not read: 1 resource, 1 target",
            "",
            "## What to migrate first",
            "",
            "All 3 findings, highest-ranked first.",
            "",
            "| # | Priority | Score | Asset | Algorithm | Resource |",
            "| ---: | --- | ---: | --- | --- | --- |",
            "| 1 | Critical | 80 | `web-cert` | `RSA-2048` | `/res/a1` |",
            "| 2 | Medium | 55 | `api-cert` | `RSA-2048` | `/res/a2` |",
            "| 3 | Low | 10 | - | `RSA-2048` | `ghost` |",
            "",
            "## Details of the top findings",
            "",
            "### 1. `web-cert`",
            "",
            "- Finding: `QDAY1001` `RSA key in a long-lived certificate`",
            "- `The certificate uses RSA.`",
            "- Priority: Critical (score 80)",
            "- Algorithm: `RSA-2048`, used as PublicKey; Vulnerable",
            "- Exposure: Authentication. Who can fix it: CustomerControlled.",
            "- Resource: `/res/a1` (`Microsoft.KeyVault/vaults/certificates`)",
            "- Certificate: subject `CN=web, O=Example`, issuer `CN=issuer`, valid 2025-01-02 to 2031-03-04, certificate authority",
            "- SHA-256 thumbprint: `AABB`",
            "",
            "| Points | Factor | Why |",
            "| ---: | --- | --- |",
            "| 40 | `VulnerableAlgorithm` | `RSA is quantum-vulnerable` |",
            "| -30 | `Expired` | `The certificate has expired` |",
            "",
            "### 2. `api-cert`",
            "",
            "- Finding: `QDAY1002` `EC key`",
            "- `The certificate uses an elliptic curve.`",
            "- Priority: Medium (score 55)",
            "- Algorithm: `RSA-2048`, used as PublicKey; Vulnerable",
            "- Exposure: Confidentiality. Who can fix it: ProviderControlled.",
            "- Resource: `/res/a2` (`Microsoft.KeyVault/vaults/certificates`)",
            "- Certificate: subject `CN=api`, issuer `CN=issuer`, valid 2024-05-06 to 2026-07-08",
            "- SHA-256 thumbprint: `AABB`",
            "",
            "### 3. -",
            "",
            "- Finding: `QDAY1003` `Unknown key`",
            "- `The asset is not in the result.`",
            "- Priority: Low (score 10)",
            "- Algorithm: `RSA-2048`, used as PublicKey; Vulnerable",
            "- Exposure: Unknown. Who can fix it: Unknown.",
            "- Resource: `ghost`",
            "",
            "## All findings",
            "",
            "| # | Priority | Score | Rule | Asset | Algorithm | Exposure | Resource |",
            "| ---: | --- | ---: | --- | --- | --- | --- | --- |",
            "| 1 | Critical | 80 | `QDAY1001` | `web-cert` | `RSA-2048` | Authentication | `/res/a1` |",
            "| 2 | Medium | 55 | `QDAY1002` | `api-cert` | `RSA-2048` | Confidentiality | `/res/a2` |",
            "| 3 | Low | 10 | `QDAY1003` | - | `RSA-2048` | Unknown | `ghost` |",
            "",
            "## Not read",
            "",
            "| Reason | Error code | Resource type | Resource |",
            "| --- | --- | --- | --- |",
            "| Forbidden | `AuthorizationFailed` | `Microsoft.KeyVault/vaults` | `/skipped/1` |",
            "",
            "## Not resolved",
            "",
            "| Reason | Error code | Kind | Target |",
            "| --- | --- | --- | --- |",
            "| NotFound | `SubscriptionNotFound` | `subscription` | `sub-1` |",
            "",
            "## Scopes",
            "",
            "| Scope | Kind | Analyzer | Status | Examined | Skipped | Assets |",
            "| --- | --- | --- | --- | ---: | ---: | ---: |",
            "| `Production` | `subscription` | `azure.keyvault` | Completed | 12 | 1 | 2 |",
            "",
            "## How to read this report",
            "",
            "QDay reads the configuration of cloud resources. It does not see which protocols are negotiated",
            "at run time or what cryptography an application uses in its own code. A report without findings",
            "does not mean an estate without quantum-vulnerable cryptography.",
            "",
            "A finding's score is the sum of its factors, kept between 0 and 100. This scan used these points:",
            "quantum-vulnerable algorithm 40, unrecognised algorithm 20,",
            "weakened algorithm 10, hybrid algorithm 5, confidentiality",
            "exposure 30, authentication exposure 10, certificate",
            "authority 15, valid beyond 2030 15, expired -30.",
            "Priorities start at these scores: critical 80, high 60, medium",
            "40, low 20.",
        ];
        var expected = string.Join("\n", expectedLines) + "\n";

        var text = await WriteTextAsync(FixedReport());

        Assert.Equal(expected, text);
    }

    [Fact]
    public async Task The_two_tables_of_findings_have_these_columns_and_none_of_them_is_the_day_a_certificate_ends()
    {
        var text = await WriteTextAsync(FixedReport());

        var headers = text.Split('\n').Where(line => line.StartsWith("| # |", StringComparison.Ordinal)).ToArray();
        Assert.Equal(
            [
                "| # | Priority | Score | Asset | Algorithm | Resource |",
                "| # | Priority | Score | Rule | Asset | Algorithm | Exposure | Resource |",
            ],
            headers);
        Assert.DoesNotContain("Valid until", text, StringComparison.Ordinal);
        Assert.Contains("valid 2025-01-02 to 2031-03-04", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_empty_result_has_the_title_the_status_the_summary_with_zeros_and_the_last_part()
    {
        var text = await WriteTextAsync(Report(Result()));

        var headings = text.Split('\n').Where(l => l.StartsWith('#')).ToArray();
        Assert.Equal(["# QDay report", "## Executive summary", "## Summary", "## How to read this report"], headings);
        Assert.Contains("Written by `QDay` `1.2.3`. Scan finished 2030-01-01 00:01 UTC. Status: **Complete**.\n", text, StringComparison.Ordinal);
        Assert.Contains(
            "- Quantum-safe assets: 0 of 0\n- Findings: 0 (0 critical, 0 high, 0 medium, 0 low, 0 informational)\n- Exposure: 0 confidentiality, 0 authentication, 0 unknown\n"
            + "- Who can fix it: 0 customer-controlled, 0 provider-controlled, 0 unknown\n- Scopes scanned: 0\n- Not read: 0 resources, 0 targets\n",
            text,
            StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("", "0 of 0")]
    [InlineData("S", "1 of 1")]
    [InlineData("S,S,S", "3 of 3")]
    [InlineData("V", "0 of 1")]
    [InlineData("V,U,W", "0 of 3")]
    [InlineData("S,V", "1 of 2")]
    [InlineData("S,V,S,V,V", "2 of 5")]
    [InlineData("T", "0 of 1")]
    [InlineData("N", "0 of 1")]
    [InlineData("X", "0 of 1")]
    [InlineData("S,N", "1 of 2")]
    [InlineData("S+V", "0 of 1")]
    [InlineData("V+S", "0 of 1")]
    [InlineData("S+S", "1 of 1")]
    public async Task The_first_item_of_the_summary_is_the_number_of_assets_that_are_quantum_safe_out_of_all_assets(string assets, string numbers)
    {
        var text = await WriteTextAsync(Report(Result(AssetsOf(assets))));

        Assert.Contains("## Summary\n\n- Quantum-safe assets: " + numbers + "\n- Findings: ", text, StringComparison.Ordinal);
        Assert.DoesNotContain("Assets found", text, StringComparison.Ordinal);
        Assert.Equal(1, text.Split('\n').Count(l => l.StartsWith("- Quantum-safe assets: ", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task The_verdict_comes_from_the_assets_and_not_from_the_findings()
    {
        var unsafeWithoutFinding = await WriteTextAsync(Report(Result([AssetWithSafety("a", QuantumSafety.Vulnerable)])));
        var safeWithFinding = await WriteTextAsync(Report(Result([AssetWithSafety("a", QuantumSafety.Safe)], [Finding("a"), Finding("a")])));
        var unsafeWithFinding = await WriteTextAsync(Report(Result([AssetWithSafety("a", QuantumSafety.Vulnerable)], [Finding("a")])));
        var missingAsset = await WriteTextAsync(Report(Result([AssetWithSafety("a", QuantumSafety.Safe)], [Finding("ghost")])));

        Assert.Contains("- Quantum-safe assets: 0 of 1\n- Findings: 0 ", unsafeWithoutFinding, StringComparison.Ordinal);
        Assert.Contains("- Quantum-safe assets: 1 of 1\n- Findings: 2 ", safeWithFinding, StringComparison.Ordinal);
        Assert.Contains("- Quantum-safe assets: 0 of 1\n- Findings: 1 ", unsafeWithFinding, StringComparison.Ordinal);
        Assert.Contains("- Quantum-safe assets: 1 of 1\n- Findings: 1 ", missingAsset, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_numbers_of_the_verdict_have_no_group_separator_under_any_culture()
    {
        var assets = Enumerable.Range(0, 1234).Select(i => AssetWithSafety("a" + i, i < 1000 ? QuantumSafety.Safe : QuantumSafety.Vulnerable)).ToArray();
        string text;
        using (Culture("de-DE"))
        {
            text = await WriteTextAsync(Report(Result(assets)));
        }

        Assert.Contains("- Quantum-safe assets: 1000 of 1234\n", text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(ScanStatus.Complete, "Complete", false)]
    [InlineData(ScanStatus.Partial, "Partial", true)]
    [InlineData(ScanStatus.NothingScanned, "Nothing scanned", true)]
    [InlineData(ScanStatus.Unknown, "Unknown", true)]
    [InlineData((ScanStatus)99, "Unknown", true)]
    public async Task The_incomplete_block_follows_the_status(ScanStatus status, string name, bool incomplete)
    {
        var result = Result(skipped: [Skipped(), Skipped("/skipped/2")], unresolved: [Unresolved()]) with { Status = status };

        var text = await WriteTextAsync(Report(result));

        Assert.Contains("Status: **" + name + "**.\n", text, StringComparison.Ordinal);
        const string Block =
            "> **The scan is incomplete.** 2 resources and 1 target could not be read. What could not be\n"
            + "> read is not in the results: see \"Not read\" and \"Not resolved\" below.\n";
        Assert.Equal(incomplete, text.Contains(Block, StringComparison.Ordinal));
        Assert.Equal(incomplete, text.Contains("incomplete", StringComparison.Ordinal));
    }

    [Fact]
    public async Task More_findings_than_the_top_count_are_cut_in_the_shortlist_and_the_details_only()
    {
        var text = await WriteTextAsync(LargeMarkdownReport(25));
        var lines = text.Split('\n');

        Assert.Contains("The 20 highest-ranked of 25 findings.\n", text, StringComparison.Ordinal);
        Assert.Equal(20, lines.Count(l => l.StartsWith("### ", StringComparison.Ordinal)));
        Assert.Contains("### 20. `cert`\n", text, StringComparison.Ordinal);
        Assert.DoesNotContain("### 21.", text, StringComparison.Ordinal);

        var shortlist = Section(lines, "## What to migrate first");
        Assert.Equal(20, shortlist.Count(l => l.StartsWith("| ", StringComparison.Ordinal)) - 2);
        var all = Section(lines, "## All findings");
        Assert.Equal(25, all.Count(l => l.StartsWith("| ", StringComparison.Ordinal)) - 2);
        Assert.StartsWith("| 25 | ", all.Last(l => l.StartsWith("| ", StringComparison.Ordinal)), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_shortlist_and_the_details_keep_the_order_of_the_findings()
    {
        var text = await WriteTextAsync(LargeMarkdownReport(3));

        Assert.Contains("| 1 | High | 80 | `cert` | `RSA-2048` | `/res/a` |\n| 2 | High | 79 |", text, StringComparison.Ordinal);
        Assert.True(text.IndexOf("- Finding: `QDAY0000`", StringComparison.Ordinal) < text.IndexOf("- Finding: `QDAY0001`", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_value_that_is_empty_is_a_dash_in_the_document()
    {
        var result = Result([Asset("a", string.Empty)], [Finding("a")], [Skipped(errorCode: null)]);

        var text = await WriteTextAsync(Report(result));

        Assert.Contains("### 1. -\n", text, StringComparison.Ordinal);
        Assert.Contains("| Forbidden | - | `Microsoft.KeyVault/vaults` | `/skipped/1` |\n", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_scope_without_a_display_name_is_shown_by_its_id()
    {
        var result = Result() with { Scopes = [Outcome(Scope("sub-9", displayName: null))] };

        var text = await WriteTextAsync(Report(result));

        Assert.Contains("| `sub-9` | `subscription` |", text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public async Task A_scope_whose_display_name_is_empty_or_white_space_is_shown_by_its_id(string displayName)
    {
        var result = Result() with { Scopes = [Outcome(Scope("sub-8", displayName))] };

        var text = await WriteTextAsync(Report(result));

        Assert.Contains("| `sub-8` | `subscription` |", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_finding_with_an_empty_or_a_null_description_has_no_description_line_and_no_line_is_a_lone_dash()
    {
        var empty = Finding("a", "QDAY1001") with { Description = string.Empty };
        var missing = Finding("a", "QDAY1002") with { Description = null! };
        var result = Result([Asset("a")], [empty, missing]);

        var text = await WriteTextAsync(Report(result));

        Assert.DoesNotContain(text.Split('\n'), line => line == "- -");
        Assert.Contains("- Finding: `QDAY1001` `Title`\n- Priority: High (score 80)\n", text, StringComparison.Ordinal);
        Assert.Contains("- Finding: `QDAY1002` `Title`\n- Priority: High (score 80)\n", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_description_of_white_space_only_is_a_value_like_any_other()
    {
        var result = Result([Asset("a")], [Finding("a") with { Description = "   " }]);

        var text = await WriteTextAsync(Report(result));

        Assert.Contains("- Finding: `QDAY1001` `Title`\n- `   `\n- Priority: High (score 80)\n", text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(1, "The only finding.")]
    [InlineData(2, "All 2 findings, highest-ranked first.")]
    [InlineData(12, "All 12 findings, highest-ranked first.")]
    [InlineData(20, "All 20 findings, highest-ranked first.")]
    [InlineData(21, "The 20 highest-ranked of 21 findings.")]
    [InlineData(25, "The 20 highest-ranked of 25 findings.")]
    public async Task The_sentence_above_the_shortlist_reads_as_english_for_any_count(int count, string sentence)
    {
        var text = await WriteTextAsync(LargeMarkdownReport(count));

        Assert.Contains("## What to migrate first\n\n" + sentence + "\n\n| # |", text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(0, 0, "0 resources", "0 targets")]
    [InlineData(0, 1, "0 resources", "1 target")]
    [InlineData(0, 2, "0 resources", "2 targets")]
    [InlineData(1, 0, "1 resource", "0 targets")]
    [InlineData(1, 1, "1 resource", "1 target")]
    [InlineData(1, 2, "1 resource", "2 targets")]
    [InlineData(2, 0, "2 resources", "0 targets")]
    [InlineData(2, 1, "2 resources", "1 target")]
    [InlineData(2, 2, "2 resources", "2 targets")]
    public async Task The_counts_of_what_was_not_read_take_the_singular_only_for_exactly_one(int skipped, int unresolved, string resources, string targets)
    {
        var result = Result(
            skipped: [.. Enumerable.Range(0, skipped).Select(i => Skipped("/skipped/" + i))],
            unresolved: [.. Enumerable.Range(0, unresolved).Select(_ => Unresolved())]);

        var text = await WriteTextAsync(Report(result with { Status = ScanStatus.Partial }));

        Assert.Contains("> **The scan is incomplete.** " + resources + " and " + targets + " could not be read. What could not be\n", text, StringComparison.Ordinal);
        Assert.Contains("- Not read: " + resources + ", " + targets + "\n", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_finding_without_a_certificate_has_no_certificate_lines_and_without_factors_no_table()
    {
        var result = Result([Asset("a")], [Finding("a")]);

        var text = await WriteTextAsync(Report(result));

        Assert.DoesNotContain("- Certificate:", text, StringComparison.Ordinal);
        Assert.DoesNotContain("- SHA-256 thumbprint:", text, StringComparison.Ordinal);
        Assert.DoesNotContain("| Points |", text, StringComparison.Ordinal);
        Assert.Contains("- Resource: `/res/a` (`Microsoft.KeyVault/vaults/certificates`)\n", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_weights_of_the_result_are_written()
    {
        var weights = new QDay.Core.Scoring.ScoringWeights { HorizonYear = 2041, Expired = -7, LowThreshold = 11 };

        var text = await WriteTextAsync(Report(Result() with { Weights = weights }));

        Assert.Contains("authority 15, valid beyond 2041 15, expired -7.\n", text, StringComparison.Ordinal);
        Assert.Contains("40, low 11.\n", text, StringComparison.Ordinal);
    }

    private static string[] Section(string[] lines, string heading)
    {
        var start = Array.IndexOf(lines, heading);
        Assert.True(start >= 0, heading);
        var end = start + 1;
        while (end < lines.Length && !lines[end].StartsWith("## ", StringComparison.Ordinal))
        {
            end++;
        }

        return lines[start..end];
    }
}

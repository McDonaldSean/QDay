// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

namespace QDay.Cli.Tests;

public class MilestoneOutputTests
{
    private static async Task<TestEnvironment> ScanAsync(Action<FakeScan> arrange, params string[] args)
    {
        var environment = new TestEnvironment();
        arrange(environment.Scan);
        await environment.RunAsync(["scan", "--quiet", .. args]);
        return environment;
    }

    [Fact]
    public async Task The_milestones_come_right_after_the_summary_lines_and_count_the_assets_of_each()
    {
        var environment = await ScanAsync(scan => scan.Assets.AddRange([TestAssets.Safe(), TestAssets.Vulnerable(), TestAssets.RootCertificate(), TestAssets.Unknown()]));

        var lines = environment.OutLines;
        Assert.StartsWith("Migrate first: ", lines[4], StringComparison.Ordinal);
        Assert.Equal(string.Empty, lines[5]);
        Assert.Equal("Dated milestones (assets each one applies to; an asset can count for several):", lines[6]);
        Assert.Matches(@"^  2030-12-31  0  SHA-1 and 224-bit hashes disallowed after 2030 +\(Systems that follow NIST standards \(US federal systems and FIPS-validated modules\)\)$", lines[7]);
        Assert.Matches(@"^  2030-12-31  2  Quantum-vulnerable public-key algorithms deprecated after 2030 +\(Systems that follow NIST standards \(US federal systems and FIPS-validated modules\)\)$", lines[8]);
        Assert.Matches(@"^  2030-12-31  1  Post-quantum key establishment by 2030-12-31 +\(US federal high value assets and high-impact systems\)$", lines[9]);
        Assert.Matches(@"^  2031-12-31  1  Post-quantum digital signatures by 2031-12-31 +\(US federal high value assets and high-impact systems\)$", lines[10]);
        Assert.Matches(@"^  2035-12-31  2  Quantum-vulnerable public-key algorithms disallowed after 2035 +\(Systems that follow NIST standards \(US federal systems and FIPS-validated modules\)\)$", lines[11]);
        Assert.Equal("Assets that are not quantum-safe and have no dated milestone: 1", lines[12]);
        Assert.DoesNotContain("The scan is incomplete: resources that could not be read are not counted.", lines);
    }

    [Fact]
    public async Task The_sources_are_listed_with_their_addresses_and_the_day_they_were_checked_and_no_compliance_is_claimed()
    {
        var environment = await ScanAsync(scan => scan.Assets.Add(TestAssets.Vulnerable()));

        Assert.Contains("They do not change the findings or the scores, and they are not a statement of compliance.", environment.OutLines);
        Assert.Contains("Dates as published in these sources; QDay's list was last updated 2026-12-12:", environment.OutLines);
        Assert.Contains("  NIST IR 8547 (October 2026): https://csrc.nist.gov/pubs/ir/8547/final", environment.OutLines);
        Assert.Contains("  Executive Order 14412 (2026-06-22): https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks", environment.OutLines);
        Assert.Contains(environment.OutLines, line => line.StartsWith("  OMB M-26-15 (2026-06-24): https://www.whitehouse.gov/", StringComparison.Ordinal));
    }

    [Fact]
    public async Task An_incomplete_scan_says_next_to_the_milestones_that_what_could_not_be_read_is_not_counted()
    {
        var environment = await ScanAsync(scan =>
        {
            scan.Assets.Add(TestAssets.Vulnerable());
            scan.Skipped.Add(TestAssets.Skipped("/fake/vaults/locked"));
        });

        var lines = environment.OutLines;
        var index = Array.IndexOf(lines, "The scan is incomplete: resources that could not be read are not counted.");
        Assert.True(index > 6);
        Assert.StartsWith("Assets that are not quantum-safe", lines[index + 1], StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_scan_without_assets_prints_no_milestones()
    {
        var environment = await ScanAsync(_ => { });

        Assert.DoesNotContain(environment.OutLines, line => line.Contains("milestone", StringComparison.OrdinalIgnoreCase));
    }
}

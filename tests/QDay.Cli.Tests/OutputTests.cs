// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using Microsoft.Extensions.Logging.Abstractions;

using QDay.Core.Algorithms;
using QDay.Core.Model;

namespace QDay.Cli.Tests;

public class OutputTests
{
    private static async Task<TestEnvironment> ScanAsync(Action<FakeScan> arrange, params string[] args)
    {
        var environment = new TestEnvironment();
        arrange(environment.Scan);
        await environment.RunAsync(["scan", "--quiet", .. args]);
        return environment;
    }

    [Fact]
    public async Task The_first_five_lines_lead_with_the_verdict_for_a_safe_a_vulnerable_and_an_unknown_asset()
    {
        var environment = await ScanAsync(scan => scan.Assets.AddRange([TestAssets.Safe(), TestAssets.Vulnerable(), TestAssets.Unknown()]));

        Assert.Equal(
            [
                "QDay 9.9.9-test",
                "Scan status: Complete",
                "Quantum-safe: 1 of 3 assets",
                "Scopes: 1   Findings: 2",
                "Migrate first: critical 0, high 1, medium 0, low 1, info 0",
            ],
            environment.OutLines.Take(5));
    }

    [Fact]
    public async Task One_scope_with_two_analyzers_is_one_scope_and_two_scopes_with_two_analyzers_each_are_two()
    {
        var one = await ScanAsync(scan => scan.SecondAnalyzerId = "fake.second");
        var two = await ScanAsync(scan =>
        {
            scan.SecondAnalyzerId = "fake.second";
            scan.Scopes.Add(new ScanScopeBuilder("fake", "vault", "scope-2", "Vault Two").Build());
        });

        Assert.Equal("Scopes: 1   Findings: 0", one.OutLines[3]);
        Assert.Equal("Scopes: 2   Findings: 0", two.OutLines[3]);
    }

    [Fact]
    public async Task A_result_without_assets_says_0_of_0_assets_and_has_nothing_else_to_list()
    {
        var environment = await ScanAsync(_ => { });

        Assert.Equal(
            [
                "QDay 9.9.9-test",
                "Scan status: Complete",
                "Quantum-safe: 0 of 0 assets",
                "Scopes: 1   Findings: 0",
                "Migrate first: critical 0, high 0, medium 0, low 0, info 0",
            ],
            environment.OutLines);
    }

    [Fact]
    public async Task Only_a_safe_asset_counts_as_quantum_safe()
    {
        var hybrid = TestAssets.Key("hybrid-1", "hybrid-key", TestAssets.Use(TestAssets.Named("X25519MLKEM768"), AlgorithmRole.KeyExchange));
        var noAlgorithms = TestAssets.Key("empty-1", "empty-key");
        var environment = await ScanAsync(scan => scan.Assets.AddRange([TestAssets.Safe("a-safe"), hybrid, noAlgorithms]));

        Assert.Equal("Quantum-safe: 1 of 3 assets", environment.OutLines[2]);
    }

    [Fact]
    public async Task The_list_has_a_header_line_and_the_verdict_in_the_first_column()
    {
        var environment = await ScanAsync(scan => scan.Assets.AddRange([TestAssets.Safe(), TestAssets.Vulnerable(), TestAssets.Unknown()]));

        Assert.Equal(
            [
                "Not quantum-safe, in the order to migrate (2 of 2 findings):",
                "  Safety      Asset         Algorithm  Migrate first  Rule      Resource",
                "  Vulnerable  wrapping-key  RSA-2048   high (70)      QDAY2001  /fake/vulnerable-1",
                "  Unknown     odd-key       1.2.3.4.5  low (30)       QDAY2003  /fake/unknown-1",
            ],
            Block(environment, "Not quantum-safe"));
    }

    [Fact]
    public async Task A_finding_whose_asset_has_a_post_quantum_key_and_a_classical_signature_shows_the_verdict_of_the_asset()
    {
        var environment = await ScanAsync(scan => scan.Assets.Add(TestAssets.PostQuantumKeyClassicalSignature()));

        var row = Block(environment, "Not quantum-safe")[2];

        Assert.StartsWith("  Vulnerable  mixed-cert  ", row, StringComparison.Ordinal);
        Assert.Contains("  QDAY1002  ", row, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_finding_shows_the_verdict_of_the_whole_asset_not_the_class_of_its_own_algorithm()
    {
        // One asset, two findings: AES-128 is only Weakened, but the RSA key wrap on the same asset makes the asset Vulnerable.
        var asset = TestAssets.Key(
            "two-1",
            "two-uses",
            TestAssets.Use(TestAssets.Named("AES-128"), AlgorithmRole.Encryption),
            TestAssets.Use(AlgorithmCatalog.Rsa(2048), AlgorithmRole.KeyWrap));
        var environment = await ScanAsync(scan => scan.Assets.Add(asset));

        var rows = Block(environment, "Not quantum-safe").Skip(2).ToArray();

        Assert.Equal(2, rows.Length);
        Assert.All(rows, row => Assert.StartsWith("  Vulnerable  two-uses  ", row, StringComparison.Ordinal));
        Assert.Contains(rows, row => row.Contains("QDAY2002", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_list_says_nothing_about_when_a_certificate_expires()
    {
        // QDay is about quantum readiness: the list has no column for the end of a certificate, whether it has passed or not.
        var ended = TestAssets.Certificate("c-old", "old-cert", new DateTimeOffset(2025, 12, 31, 23, 0, 0, TimeSpan.Zero), false, TestAssets.Use(AlgorithmCatalog.Rsa(2048), AlgorithmRole.PublicKey));
        var current = TestAssets.Certificate("c-current", "current-cert", new DateTimeOffset(2031, 5, 6, 0, 0, 0, TimeSpan.Zero), false, TestAssets.Use(AlgorithmCatalog.Rsa(3072), AlgorithmRole.PublicKey));
        var environment = await ScanAsync(scan => scan.Assets.AddRange([ended, current]));

        var block = Block(environment, "Not quantum-safe");

        Assert.Equal("  Safety      Asset         Algorithm  Migrate first  Rule      Resource", block[1]);
        Assert.Equal(4, block.Length);
        Assert.All(environment.OutLines, line =>
        {
            Assert.DoesNotContain("expire", line, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("2025-12-31", line, StringComparison.Ordinal);
            Assert.DoesNotContain("2031-05-06", line, StringComparison.Ordinal);
        });
    }

    [Fact]
    public async Task Columns_are_padded_to_the_widest_cell_and_no_line_ends_with_a_space()
    {
        var environment = await ScanAsync(scan => scan.Assets.AddRange([TestAssets.Vulnerable(), TestAssets.Unknown(), TestAssets.RootCertificate(name: "a-much-longer-certificate-name")]));

        Assert.Equal(
            [
                "Not quantum-safe, in the order to migrate (3 of 3 findings):",
                "  Safety      Asset                           Algorithm  Migrate first  Rule      Resource",
                "  Vulnerable  a-much-longer-certificate-name  RSA-2048   critical (80)  QDAY1001  /fake/root-1",
                "  Vulnerable  wrapping-key                    RSA-2048   high (70)      QDAY2001  /fake/vulnerable-1",
                "  Unknown     odd-key                         1.2.3.4.5  low (30)       QDAY2003  /fake/unknown-1",
            ],
            Block(environment, "Not quantum-safe"));
        Assert.All(environment.OutLines, line => Assert.Equal(line.TrimEnd(' '), line));
    }

    [Fact]
    public async Task Top_1_lists_one_finding_and_says_how_many_there_are()
    {
        var environment = await ScanAsync(scan => scan.Assets.AddRange([TestAssets.Vulnerable(), TestAssets.Unknown(), TestAssets.RootCertificate()]), "--top", "1");

        var block = Block(environment, "Not quantum-safe");

        Assert.Equal("Not quantum-safe, in the order to migrate (1 of 3 findings):", block[0]);
        Assert.Equal(3, block.Length);
        Assert.Contains("root-ca", block[2], StringComparison.Ordinal);
        Assert.Contains("critical (80)", block[2], StringComparison.Ordinal);
    }

    [Fact]
    public async Task Top_0_lists_no_findings()
    {
        var environment = await ScanAsync(scan => scan.Assets.AddRange([TestAssets.Vulnerable(), TestAssets.Unknown()]), "--top", "0");

        Assert.DoesNotContain("Not quantum-safe", environment.OutText, StringComparison.Ordinal);
        Assert.DoesNotContain("Safety", environment.OutText, StringComparison.Ordinal);
        Assert.Equal("Scopes: 1   Findings: 2", environment.OutLines[3]);
    }

    [Fact]
    public async Task Without_top_twenty_findings_are_listed()
    {
        var environment = await ScanAsync(scan =>
        {
            for (var i = 0; i < 25; i++)
            {
                scan.Assets.Add(TestAssets.Vulnerable("v-" + i.ToString("00", System.Globalization.CultureInfo.InvariantCulture)));
            }
        });

        var block = Block(environment, "Not quantum-safe");

        Assert.Equal("Not quantum-safe, in the order to migrate (20 of 25 findings):", block[0]);
        Assert.Equal(22, block.Length);
    }

    [Fact]
    public async Task The_not_read_block_counts_each_reason_and_code_then_lists_resources_and_says_how_many_more()
    {
        var environment = await ScanAsync(scan =>
        {
            scan.Assets.Add(TestAssets.Safe());
            scan.Skipped.AddRange(
            [
                TestAssets.Skipped("/fake/s1", SkipReason.Forbidden, "AuthorizationFailed", "fake/vaults"),
                TestAssets.Skipped("/fake/s2", SkipReason.Throttled, "429"),
                TestAssets.Skipped("/fake/s3", SkipReason.Forbidden, "AuthorizationFailed"),
                TestAssets.Skipped("/fake/s4", SkipReason.NotFound),
                TestAssets.Skipped("/fake/s5", SkipReason.Forbidden, "AuthorizationFailed"),
                TestAssets.Skipped("/fake/s6", SkipReason.Throttled, "429"),
            ]);
        }, "--top", "2");

        Assert.Equal(
            [
                "Not read (6):",
                "  3  Forbidden  AuthorizationFailed",
                "  2  Throttled  429",
                "  1  NotFound  -",
                "  Forbidden  AuthorizationFailed  fake/vaults  /fake/s1",
                "  Throttled  429  fake/keys  /fake/s2",
                "  ... and 4 more",
            ],
            Block(environment, "Not read"));
    }

    [Fact]
    public async Task Counts_that_are_equal_are_ordered_by_reason_and_then_by_error_code()
    {
        var environment = await ScanAsync(scan => scan.Skipped.AddRange(
        [
            TestAssets.Skipped("/fake/s1", SkipReason.Forbidden, "B"),
            TestAssets.Skipped("/fake/s2", SkipReason.Forbidden, "A"),
            TestAssets.Skipped("/fake/s3", SkipReason.Error),
        ]), "--top", "0");

        Assert.Equal(
            [
                "Not read (3):",
                "  1  Error  -",
                "  1  Forbidden  A",
                "  1  Forbidden  B",
                "  ... and 3 more",
            ],
            Block(environment, "Not read"));
    }

    [Fact]
    public async Task Without_more_resources_than_top_there_is_no_and_more_line()
    {
        var environment = await ScanAsync(scan => scan.Skipped.Add(TestAssets.Skipped("/fake/s1", SkipReason.Forbidden, "X")));

        Assert.Equal(
            [
                "Not read (1):",
                "  1  Forbidden  X",
                "  Forbidden  X  fake/keys  /fake/s1",
            ],
            Block(environment, "Not read"));
    }

    [Fact]
    public async Task The_not_resolved_block_lists_every_target_that_could_not_be_resolved()
    {
        var environment = await ScanAsync(scan =>
        {
            scan.Assets.Add(TestAssets.Safe());
            scan.Unresolved.AddRange(
            [
                TestAssets.Unresolved("/subscriptions/one", SkipReason.NotFound, "SubscriptionNotFound"),
                TestAssets.Unresolved("/subscriptions/two", SkipReason.Forbidden),
            ]);
        }, "--top", "0");

        Assert.Equal(
            [
                "Not resolved (2):",
                "  NotFound  SubscriptionNotFound  subscription  /subscriptions/one",
                "  Forbidden  -  subscription  /subscriptions/two",
            ],
            Block(environment, "Not resolved"));
    }

    [Fact]
    public async Task A_sign_in_failure_gets_both_hints()
    {
        var environment = await ScanAsync(scan =>
        {
            scan.Assets.Add(TestAssets.Safe());
            scan.Skipped.Add(TestAssets.Skipped("/fake/s1", SkipReason.AuthenticationFailed, "AuthenticationFailedException"));
        });

        Assert.Equal(
            [
                string.Empty,
                "Sign-in failed. Run \"az login\", or choose another way to sign in with --credential.",
                "The scan is incomplete: what could not be read is not in the results. \"qday permissions\" lists what the scan needs.",
            ],
            environment.OutLines.TakeLast(3));
    }

    [Fact]
    public async Task A_sign_in_failure_of_a_target_gets_the_sign_in_hint()
    {
        var environment = await ScanAsync(scan => scan.Unresolved.Add(TestAssets.Unresolved("/subscriptions/one", SkipReason.AuthenticationFailed)));

        Assert.Contains("Sign-in failed. Run \"az login\", or choose another way to sign in with --credential.", environment.OutLines);
    }

    [Fact]
    public async Task An_incomplete_scan_without_a_sign_in_failure_gets_only_the_incomplete_hint()
    {
        var environment = await ScanAsync(scan =>
        {
            scan.Assets.Add(TestAssets.Safe());
            scan.Skipped.Add(TestAssets.Skipped("/fake/s1"));
        });

        Assert.DoesNotContain("Sign-in", environment.OutText, StringComparison.Ordinal);
        Assert.Equal("The scan is incomplete: what could not be read is not in the results. \"qday permissions\" lists what the scan needs.", environment.OutLines[^1]);
    }

    [Fact]
    public async Task A_complete_scan_gets_no_hint()
    {
        var environment = await ScanAsync(scan => scan.Assets.AddRange([TestAssets.Safe(), TestAssets.Vulnerable()]));

        Assert.DoesNotContain("Sign-in", environment.OutText, StringComparison.Ordinal);
        Assert.DoesNotContain("incomplete", environment.OutText, StringComparison.Ordinal);
        Assert.DoesNotContain("qday permissions", environment.OutText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_whole_output_of_a_partial_scan_is_exactly_this()
    {
        var environment = await ScanAsync(scan =>
        {
            scan.Assets.AddRange([TestAssets.Safe(), TestAssets.Vulnerable()]);
            scan.Skipped.Add(TestAssets.Skipped("/fake/vaults/locked", SkipReason.Forbidden, "AuthorizationFailed", "fake/vaults"));
        });

        Assert.Equal(
            [
                "QDay 9.9.9-test",
                "Scan status: Partial",
                "Quantum-safe: 1 of 2 assets",
                "Scopes: 1   Findings: 1",
                "Migrate first: critical 0, high 1, medium 0, low 0, info 0",
                string.Empty,
                "Dated milestones (assets each one applies to; an asset can count for several):",
                "  2030-12-31  0  SHA-1 and 224-bit hashes disallowed after 2030                  (Systems that follow NIST standards (US federal systems and FIPS-validated modules))",
                "  2030-12-31  1  Quantum-vulnerable public-key algorithms deprecated after 2030  (Systems that follow NIST standards (US federal systems and FIPS-validated modules))",
                "  2030-12-31  1  Post-quantum key establishment by 2030-12-31                    (US federal high value assets and high-impact systems)",
                "  2031-12-31  0  Post-quantum digital signatures by 2031-12-31                   (US federal high value assets and high-impact systems)",
                "  2035-12-31  1  Quantum-vulnerable public-key algorithms disallowed after 2035  (Systems that follow NIST standards (US federal systems and FIPS-validated modules))",
                "The scan is incomplete: resources that could not be read are not counted.",
                "Assets that are not quantum-safe and have no dated milestone: 0",
                "Deprecated means use is discouraged and carries risk; disallowed means it may no longer be used under that standard. A date \"after 2030\" is shown as 2030-12-31: the status starts on 2031-01-01.",
                "The milestones for US federal systems apply only to US federal high value assets and high-impact systems, not to national security systems.",
                "They do not change the findings or the scores, and they are not a statement of compliance.",
                "Dates as published in these sources; QDay's list was last updated 2026-12-12:",
                "  NIST IR 8547 (October 2026): https://csrc.nist.gov/pubs/ir/8547/final",
                "  Executive Order 14412 (2026-06-22): https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks",
                "  OMB M-26-15 (2026-06-24): https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf",
                string.Empty,
                "Not quantum-safe, in the order to migrate (1 of 1 findings):",
                "  Safety      Asset         Algorithm  Migrate first  Rule      Resource",
                "  Vulnerable  wrapping-key  RSA-2048   high (70)      QDAY2001  /fake/vulnerable-1",
                string.Empty,
                "Not read (1):",
                "  1  Forbidden  AuthorizationFailed",
                "  Forbidden  AuthorizationFailed  fake/vaults  /fake/vaults/locked",
                string.Empty,
                "The scan is incomplete: what could not be read is not in the results. \"qday permissions\" lists what the scan needs.",
            ],
            environment.OutLines);
    }

    [Fact]
    public async Task Equal_counts_are_ordered_by_reason_before_the_error_code_and_ordinally()
    {
        var environment = new TestEnvironment();
        environment.Scan.Skipped.AddRange(
        [
            TestAssets.Skipped("/fake/s1", SkipReason.Throttled, "A"),
            TestAssets.Skipped("/fake/s2", SkipReason.Forbidden, "b"),
            TestAssets.Skipped("/fake/s3", SkipReason.Forbidden, "C"),
        ]);

        await environment.RunAsync("scan", "--quiet", "--top", "0");

        // Forbidden before Throttled although "A" < "b"; "C" before "b" because the order is ordinal.
        Assert.Equal(["  1  Forbidden  C", "  1  Forbidden  b", "  1  Throttled  A"], environment.OutLines.Where(l => l.StartsWith("  1  ", StringComparison.Ordinal)));
    }

    [Theory]
    [InlineData(SkipReason.Unknown)]
    [InlineData(SkipReason.Forbidden)]
    [InlineData(SkipReason.AuthenticationFailed)]
    [InlineData(SkipReason.TenantMismatch)]
    [InlineData(SkipReason.NetworkDenied)]
    [InlineData(SkipReason.Unreachable)]
    [InlineData(SkipReason.Throttled)]
    [InlineData(SkipReason.NotFound)]
    [InlineData(SkipReason.Unsupported)]
    [InlineData(SkipReason.Error)]
    public async Task Every_skip_reason_is_printed_by_its_name_for_a_resource_and_for_a_target(SkipReason reason)
    {
        var environment = new TestEnvironment();
        environment.Scan.Skipped.Add(TestAssets.Skipped("/fake/s1", reason, "CODE"));
        environment.Scan.Unresolved.Add(TestAssets.Unresolved("/subscriptions/x", reason, "CODE"));

        await environment.RunAsync("scan", "--quiet");

        Assert.Contains($"  1  {reason}  CODE", environment.OutLines);
        Assert.Contains($"  {reason}  CODE  fake/keys  /fake/s1", environment.OutLines);
        Assert.Contains($"  {reason}  CODE  subscription  /subscriptions/x", environment.OutLines);
    }

    [Fact]
    public void Every_skip_reason_of_the_library_is_in_the_theory_above()
    {
        Assert.Equal(10, Enum.GetValues<SkipReason>().Length);
    }

    [Fact]
    public async Task A_weakened_and_a_transitional_asset_show_their_own_verdict()
    {
        var weakened = TestAssets.Key("w-1", "weak-key", TestAssets.Use(TestAssets.Named("AES-128"), AlgorithmRole.Encryption));
        var hybrid = TestAssets.Key("t-1", "hybrid-key", TestAssets.Use(TestAssets.Named("X25519MLKEM768"), AlgorithmRole.KeyExchange));
        var environment = new TestEnvironment();
        environment.Scan.Assets.AddRange([weakened, hybrid]);

        await environment.RunAsync("scan", "--quiet");

        Assert.Contains(environment.OutLines, line => line.StartsWith("  Weakened      weak-key ", StringComparison.Ordinal));
        Assert.Contains(environment.OutLines, line => line.StartsWith("  Transitional  hybrid-key ", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_scan_that_read_nothing_gets_the_incomplete_hint()
    {
        var environment = new TestEnvironment();
        environment.Scan.Scopes.Clear();

        await environment.RunAsync("scan", "--quiet");

        Assert.Contains("Scan status: NothingScanned", environment.OutLines);
        Assert.StartsWith("The scan is incomplete", environment.OutLines[^1], StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_resource_id_that_ends_in_a_space_leaves_no_trailing_space_on_a_line()
    {
        var environment = new TestEnvironment();
        environment.Scan.Assets.Add(TestAssets.Vulnerable("v-end "));

        await environment.RunAsync("scan", "--quiet");

        Assert.All(environment.OutLines, line => Assert.Equal(line.TrimEnd(' '), line));
        Assert.Contains(environment.OutLines, line => line.EndsWith("/fake/v-end", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_algorithm_column_keeps_the_case_of_the_name()
    {
        var environment = new TestEnvironment();
        environment.Scan.Assets.Add(TestAssets.PostQuantumKeyClassicalSignature());

        await environment.RunAsync("scan", "--quiet");

        Assert.Contains(environment.OutLines, line => line.Contains("  SHA256withRSA  ", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_finding_whose_asset_is_not_in_the_result_shows_the_safety_of_the_finding_and_dashes()
    {
        var scan = new FakeScan();
        scan.Assets.Add(TestAssets.Vulnerable());
        var result = await scan.CreateEngine(NullLoggerFactory.Instance).RunAsync(null, TestContext.Current.CancellationToken);

        var lines = ScanSummary.Format(result with { Assets = [] }, "v", 20, []);

        Assert.Contains("  Vulnerable  -      RSA-2048   high (70)      QDAY2001  -", lines);
    }

    [Fact]
    public async Task Two_assets_whose_ids_differ_only_in_case_keep_their_own_names()
    {
        var environment = new TestEnvironment();
        environment.Scan.Assets.AddRange([TestAssets.Vulnerable("ID-1", "upper-name"), TestAssets.Vulnerable("id-1", "lower-name")]);

        await environment.RunAsync("scan", "--quiet");

        Assert.Contains(environment.OutLines, line => line.Contains("upper-name", StringComparison.Ordinal) && line.EndsWith("/fake/ID-1", StringComparison.Ordinal));
        Assert.Contains(environment.OutLines, line => line.Contains("lower-name", StringComparison.Ordinal) && line.EndsWith("/fake/id-1", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_version_line_is_sanitized()
    {
        var environment = new TestEnvironment();
        environment.Use(e => e with { Version = "1.0\u001b[31m\u202E-x" });

        await environment.RunAsync("scan", "--quiet");

        Assert.Equal("QDay 1.0?[31m?-x", environment.OutLines[0]);
    }

    /// <summary>Gets the lines of a block of the output: from its title up to the empty line that ends it.</summary>
    private static string[] Block(TestEnvironment environment, string titleStart)
    {
        var lines = environment.OutLines;
        var start = Array.FindIndex(lines, line => line.StartsWith(titleStart, StringComparison.Ordinal));
        Assert.True(start >= 0, $"No block starts with '{titleStart}':\n{environment.OutText}");
        var end = Array.FindIndex(lines, start, line => line.Length == 0);
        return end < 0 ? lines[start..] : lines[start..end];
    }
}

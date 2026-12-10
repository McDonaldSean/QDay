// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

using QDay.Core.Model;
using QDay.Core.Scoring;

using static QDay.Reporting.Tests.CsvTestSupport;
using static QDay.Reporting.Tests.JsonTestSupport;
using static QDay.Reporting.Tests.SarifTestSupport;

namespace QDay.Reporting.Tests;

public class SarifReportWriterTests
{
    private static ScanReport OneFinding(Finding finding, params CryptoAsset[] assets) => Report(Result(assets, [finding]));

    private static JsonElement ResultOf(JsonDocument document) => Results(document)[0];

    private static JsonElement LogicalLocation(JsonElement result) =>
        result.GetProperty("locations")[0].GetProperty("logicalLocations")[0];

    [Fact]
    public async Task The_whole_document_of_the_fixed_report_is_this()
    {
        var bytes = await WriteBytesAsync(new SarifReportWriter(), FixedReport());

        using var document = Parse(new SarifReportWriter(), bytes);
        Assert.Equal(SarifFixedDocument.Text + "\n", Text(bytes));
    }

    [Fact]
    public async Task The_same_report_gives_the_same_bytes()
    {
        var first = await WriteBytesAsync(new SarifReportWriter(), FixedReport());
        var second = await WriteBytesAsync(new SarifReportWriter(), FixedReport());

        Assert.Equal(first, second);
    }

    [Fact]
    public async Task The_document_has_its_properties_in_the_fixed_order()
    {
        using var document = await WriteAsync(FixedReport());

        Assert.Equal(["$schema", "version", "runs"], document.RootElement.EnumerateObject().Select(p => p.Name));
        Assert.Equal(["tool", "invocations", "results", "properties"], Run(document).EnumerateObject().Select(p => p.Name));
        var driver = Run(document).GetProperty("tool").GetProperty("driver");
        Assert.Equal(["name", "version", "rules", "notifications"], driver.EnumerateObject().Select(p => p.Name));
        Assert.Equal(
            ["executionSuccessful", "startTimeUtc", "endTimeUtc", "toolExecutionNotifications"],
            Invocation(document).EnumerateObject().Select(p => p.Name));
        Assert.Equal(
            ["ruleId", "ruleIndex", "level", "rank", "message", "locations", "partialFingerprints", "properties"],
            ResultOf(document).EnumerateObject().Select(p => p.Name));
    }

    [Fact]
    public async Task The_tool_name_and_version_of_the_report_are_written()
    {
        using var document = await WriteAsync(new ScanReport(Result(), "9.8.7", "Other tool"));

        var driver = Run(document).GetProperty("tool").GetProperty("driver");
        Assert.Equal("Other tool", driver.GetProperty("name").GetString());
        Assert.Equal("9.8.7", driver.GetProperty("version").GetString());
    }

    // Rules

    [Fact]
    public async Task The_eight_rules_of_the_catalog_are_listed_in_order_with_every_text()
    {
        using var document = await WriteAsync(FixedReport());

        var rules = Rules(document);
        Assert.Equal(8, rules.GetArrayLength());
        for (var i = 0; i < 8; i++)
        {
            var catalog = FindingRules.All[i];
            var rule = rules[i];

            Assert.Equal(["id", "name", "shortDescription", "fullDescription", "help", "defaultConfiguration", "properties"], rule.EnumerateObject().Select(p => p.Name));
            Assert.Equal(catalog.Id, rule.GetProperty("id").GetString());
            Assert.Equal(catalog.Name, rule.GetProperty("name").GetString());
            Assert.Equal(catalog.Title, rule.GetProperty("shortDescription").GetProperty("text").GetString());
            Assert.Equal(catalog.Description, rule.GetProperty("fullDescription").GetProperty("text").GetString());
            Assert.Equal(catalog.Guidance, rule.GetProperty("help").GetProperty("text").GetString());
            Assert.Equal(catalog.Safety.ToString(), rule.GetProperty("properties").GetProperty("quantumSafety").GetString());
            Assert.Equal(["tags", "quantumSafety"], rule.GetProperty("properties").EnumerateObject().Select(p => p.Name));
            Assert.Equal(
                ["security", "cryptography", "post-quantum"],
                rule.GetProperty("properties").GetProperty("tags").EnumerateArray().Select(t => t.GetString()));
        }
    }

    [Theory]
    [InlineData("QDAY1001", "warning")]
    [InlineData("QDAY1002", "warning")]
    [InlineData("QDAY1003", "note")]
    [InlineData("QDAY1004", "note")]
    [InlineData("QDAY2001", "warning")]
    [InlineData("QDAY2002", "note")]
    [InlineData("QDAY2003", "note")]
    [InlineData("QDAY2004", "note")]
    public async Task The_default_level_of_a_rule_is_warning_for_a_vulnerable_algorithm_and_note_otherwise(string id, string level)
    {
        using var document = await WriteAsync(Report(Result()));

        var rule = Rules(document).EnumerateArray().Single(r => r.GetProperty("id").GetString() == id);
        Assert.Equal(level, rule.GetProperty("defaultConfiguration").GetProperty("level").GetString());
    }

    [Fact]
    public async Task All_eight_rules_are_listed_also_for_an_empty_report()
    {
        using var document = await WriteAsync(Report(Result()));

        Assert.Equal(FindingRules.All.Select(r => r.Id), Rules(document).EnumerateArray().Select(r => r.GetProperty("id").GetString()));
    }

    [Fact]
    public async Task The_four_notification_descriptors_are_always_listed()
    {
        using var document = await WriteAsync(Report(Result()));

        var descriptors = Run(document).GetProperty("tool").GetProperty("driver").GetProperty("notifications");
        Assert.Equal(
            [
                ("QDAY9001", "ScanIncomplete", "The scan did not cover everything it was asked to cover", "warning"),
                ("QDAY9002", "ResourceSkipped", "A resource could not be read", "warning"),
                ("QDAY9003", "TargetUnresolved", "A scan target could not be resolved", "warning"),
                ("QDAY9004", "ScopeFailed", "An analyzer failed on a scope", "error"),
            ],
            descriptors.EnumerateArray().Select(d => (
                d.GetProperty("id").GetString(),
                d.GetProperty("name").GetString(),
                d.GetProperty("shortDescription").GetProperty("text").GetString(),
                d.GetProperty("defaultConfiguration").GetProperty("level").GetString())));
    }

    [Fact]
    public async Task A_result_points_at_the_rule_with_its_rule_id()
    {
        var findings = FindingRules.All.Select((r, i) => Finding("a", r.Id) with { Id = "f" + i }).ToArray();
        using var document = await WriteAsync(Report(Result(findings: findings)));

        for (var i = 0; i < findings.Length; i++)
        {
            var result = Results(document)[i];
            Assert.Equal(FindingRules.All[i].Id, result.GetProperty("ruleId").GetString());
            Assert.Equal(i, result.GetProperty("ruleIndex").GetInt32());
            Assert.Equal(result.GetProperty("ruleId").GetString(), Rules(document)[result.GetProperty("ruleIndex").GetInt32()].GetProperty("id").GetString());
        }
    }

    [Theory]
    [InlineData("QDAY1009")]
    [InlineData("qday1001")]
    [InlineData("QDAY1001 ")]
    public async Task A_rule_id_that_the_catalog_does_not_know_has_no_rule_index(string ruleId)
    {
        using var document = await WriteAsync(OneFinding(Finding("a", ruleId)));

        var result = ResultOf(document);
        Assert.Equal(ruleId, result.GetProperty("ruleId").GetString());
        Assert.False(result.TryGetProperty("ruleIndex", out _));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public async Task A_null_or_empty_rule_id_has_neither_a_rule_id_nor_a_rule_index(string? ruleId)
    {
        using var document = await WriteAsync(OneFinding(Finding("a") with { RuleId = ruleId! }));

        var result = ResultOf(document);
        Assert.False(result.TryGetProperty("ruleId", out _));
        Assert.False(result.TryGetProperty("ruleIndex", out _));
    }

    // Level and rank

    [Theory]
    [InlineData(FindingPriority.Critical, "error")]
    [InlineData(FindingPriority.High, "error")]
    [InlineData(FindingPriority.Medium, "warning")]
    [InlineData(FindingPriority.Low, "note")]
    [InlineData(FindingPriority.Info, "note")]
    [InlineData((FindingPriority)(-1), "warning")]
    [InlineData((FindingPriority)5, "warning")]
    [InlineData((FindingPriority)1000, "warning")]
    public async Task The_level_comes_from_the_priority(FindingPriority priority, string level)
    {
        using var document = await WriteAsync(OneFinding(Finding("a") with { Priority = priority }));

        Assert.Equal(level, ResultOf(document).GetProperty("level").GetString());
    }

    [Theory]
    [InlineData(-5, 0)]
    [InlineData(0, 0)]
    [InlineData(65, 65)]
    [InlineData(100, 100)]
    [InlineData(250, 100)]
    [InlineData(int.MinValue, 0)]
    [InlineData(int.MaxValue, 100)]
    public async Task The_rank_is_the_score_limited_to_0_to_100_while_the_property_keeps_the_raw_score(int score, int rank)
    {
        using var document = await WriteAsync(OneFinding(Finding("a", score: score)));

        var result = ResultOf(document);
        Assert.Equal(JsonValueKind.Number, result.GetProperty("rank").ValueKind);
        Assert.Equal(rank, result.GetProperty("rank").GetInt32());
        Assert.Equal(score, result.GetProperty("properties").GetProperty("score").GetInt32());
    }

    // Message

    [Theory]
    [InlineData("desc", "title", "QDAY1001", "desc")]
    [InlineData(null, "title", "QDAY1001", "title")]
    [InlineData("", "title", "QDAY1001", "title")]
    [InlineData(null, null, "QDAY1001", "QDAY1001")]
    [InlineData("", "", "QDAY1001", "QDAY1001")]
    [InlineData(null, "", "QDAY1001", "QDAY1001")]
    [InlineData(null, null, null, "Finding")]
    [InlineData("", "", "", "Finding")]
    [InlineData(null, "", null, "Finding")]
    [InlineData(" ", "title", "QDAY1001", " ")]
    public async Task The_message_is_the_description_then_the_title_then_the_rule_id_then_the_word_finding(string? description, string? title, string? ruleId, string expected)
    {
        var finding = Finding("a") with { Description = description!, Title = title!, RuleId = ruleId! };
        using var document = await WriteAsync(OneFinding(finding));

        Assert.Equal(expected, ResultOf(document).GetProperty("message").GetProperty("text").GetString());
    }

    // Location

    [Fact]
    public async Task A_found_asset_gives_its_name_and_its_resource_id()
    {
        using var document = await WriteAsync(OneFinding(Finding("a1"), Asset("a1", "web-cert")));

        var result = ResultOf(document);
        Assert.Equal(1, result.GetProperty("locations").GetArrayLength());
        Assert.Equal(1, result.GetProperty("locations")[0].GetProperty("logicalLocations").GetArrayLength());
        var location = LogicalLocation(result);
        Assert.Equal(["name", "fullyQualifiedName", "kind"], location.EnumerateObject().Select(p => p.Name));
        Assert.Equal("web-cert", location.GetProperty("name").GetString());
        Assert.Equal("/res/a1", location.GetProperty("fullyQualifiedName").GetString());
        Assert.Equal("resource", location.GetProperty("kind").GetString());
    }

    [Fact]
    public async Task A_found_asset_with_an_empty_resource_id_uses_the_asset_id()
    {
        var asset = Asset("a1", "web-cert");
        asset = asset with { Location = asset.Location with { ResourceId = string.Empty } };
        using var document = await WriteAsync(OneFinding(Finding("a1"), asset));

        Assert.Equal("a1", LogicalLocation(ResultOf(document)).GetProperty("fullyQualifiedName").GetString());
    }

    [Fact]
    public async Task A_found_asset_with_an_empty_name_has_no_name_in_its_location()
    {
        using var document = await WriteAsync(OneFinding(Finding("a1"), Asset("a1", string.Empty)));

        var location = LogicalLocation(ResultOf(document));
        Assert.False(location.TryGetProperty("name", out _));
        Assert.Equal("/res/a1", location.GetProperty("fullyQualifiedName").GetString());
    }

    [Fact]
    public async Task A_found_asset_with_nothing_to_name_it_has_no_locations()
    {
        var asset = Asset(string.Empty, string.Empty);
        asset = asset with { Location = asset.Location with { ResourceId = string.Empty } };
        using var document = await WriteAsync(OneFinding(Finding(string.Empty), asset));

        Assert.False(ResultOf(document).TryGetProperty("locations", out _));
    }

    [Fact]
    public async Task A_missing_asset_has_no_name_and_the_asset_id_of_the_finding_as_its_qualified_name()
    {
        using var document = await WriteAsync(OneFinding(Finding("ghost"), Asset("other")));

        var location = LogicalLocation(ResultOf(document));
        Assert.Equal(["fullyQualifiedName", "kind"], location.EnumerateObject().Select(p => p.Name));
        Assert.Equal("ghost", location.GetProperty("fullyQualifiedName").GetString());
        Assert.False(ResultOf(document).GetProperty("properties").TryGetProperty("asset", out _));
        Assert.False(ResultOf(document).GetProperty("properties").TryGetProperty("certificate", out _));
    }

    [Fact]
    public async Task A_null_asset_id_gives_no_locations()
    {
        using var document = await WriteAsync(OneFinding(Finding("a") with { AssetId = null! }, Asset("a")));

        var result = ResultOf(document);
        Assert.False(result.TryGetProperty("locations", out _));
        Assert.False(result.GetProperty("properties").TryGetProperty("assetId", out _));
    }

    // Fingerprint

    [Fact]
    public async Task The_fingerprint_is_the_sha256_of_the_finding_id_as_64_lower_case_hex_digits()
    {
        var finding = Finding("a1") with { Id = "QDAY1001/a1" };
        using var document = await WriteAsync(OneFinding(finding));

        var fingerprints = ResultOf(document).GetProperty("partialFingerprints");
        var value = fingerprints.GetProperty("qdayFindingId/v1").GetString()!;
        Assert.Single(fingerprints.EnumerateObject());
        Assert.Equal(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("QDAY1001/a1"))).ToLowerInvariant(), value);
        Assert.Matches("^[0-9a-f]{64}$", value);
    }

    [Fact]
    public async Task The_same_finding_gives_the_same_fingerprint_in_two_reports_and_another_id_another_one()
    {
        using var first = await WriteAsync(OneFinding(Finding("a1")));
        using var second = await WriteAsync(Report(Result(findings: [Finding("zzz"), Finding("a1")])));

        static string Fingerprint(JsonElement r) => r.GetProperty("partialFingerprints").GetProperty("qdayFindingId/v1").GetString()!;
        Assert.Equal(Fingerprint(ResultOf(first)), Fingerprint(Results(second)[1]));
        Assert.NotEqual(Fingerprint(Results(second)[0]), Fingerprint(Results(second)[1]));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public async Task A_null_or_empty_finding_id_has_no_fingerprint(string? id)
    {
        using var document = await WriteAsync(OneFinding(Finding("a") with { Id = id! }));

        Assert.False(ResultOf(document).TryGetProperty("partialFingerprints", out _));
        Assert.Equal(id is null, !ResultOf(document).GetProperty("properties").TryGetProperty("findingId", out _));
    }

    [Fact]
    public async Task An_id_with_an_unpaired_surrogate_still_gives_a_fingerprint()
    {
        using var document = await WriteAsync(OneFinding(Finding("a") with { Id = "x\uD800y" }));

        Assert.Matches("^[0-9a-f]{64}$", ResultOf(document).GetProperty("partialFingerprints").GetProperty("qdayFindingId/v1").GetString()!);
    }
}

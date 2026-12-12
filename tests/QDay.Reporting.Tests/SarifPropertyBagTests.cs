// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Text.Json;

using QDay.Core.Model;
using QDay.Core.Scoring;

using static QDay.Reporting.Tests.CsvTestSupport;
using static QDay.Reporting.Tests.JsonTestSupport;
using static QDay.Reporting.Tests.SarifTestSupport;

namespace QDay.Reporting.Tests;

public class SarifPropertyBagTests
{
    private static ScanReport OneFinding(Finding finding, params CryptoAsset[] assets) => Report(Result(assets, [finding]));

    private static JsonElement ResultOf(JsonDocument document) => Results(document)[0];

    [Fact]
    public async Task The_property_bag_of_a_result_holds_every_value_with_its_type()
    {
        using var document = await WriteAsync(FixedReport());

        var properties = ResultOf(document).GetProperty("properties");
        Assert.Equal(
            ["findingId", "title", "priority", "score", "quantumSafety", "exposure", "remediability", "algorithm", "algorithmRole", "assetId", "earliestMilestoneId", "earliestMilestoneDate", "milestoneIds", "asset", "certificate", "factors"],
            properties.EnumerateObject().Select(p => p.Name));
        Assert.Equal("QDAY1001/a1", properties.GetProperty("findingId").GetString());
        Assert.Equal("Quantum-vulnerable certificate key: web-cert", properties.GetProperty("title").GetString());
        Assert.Equal("High", properties.GetProperty("priority").GetString());
        Assert.Equal(JsonValueKind.Number, properties.GetProperty("score").ValueKind);
        Assert.Equal(65, properties.GetProperty("score").GetInt32());
        Assert.Equal("Vulnerable", properties.GetProperty("quantumSafety").GetString());
        Assert.Equal("Authentication", properties.GetProperty("exposure").GetString());
        Assert.Equal("CustomerControlled", properties.GetProperty("remediability").GetString());
        Assert.Equal("RSA-2048", properties.GetProperty("algorithm").GetString());
        Assert.Equal("PublicKey", properties.GetProperty("algorithmRole").GetString());
        Assert.Equal("a1", properties.GetProperty("assetId").GetString());
        Assert.Equal("NIST-IR-8547-DEPRECATED-2030", properties.GetProperty("earliestMilestoneId").GetString());
        Assert.Equal("2030-12-31", properties.GetProperty("earliestMilestoneDate").GetString());
        Assert.Equal(
            ["NIST-IR-8547-DEPRECATED-2030", "EO-14412-SIGNATURES-2031", "NIST-IR-8547-DISALLOWED-2035"],
            properties.GetProperty("milestoneIds").EnumerateArray().Select(e => e.GetString()));

        var asset = properties.GetProperty("asset");
        Assert.Equal(
            ["name", "kind", "provider", "resourceType", "resourceId", "parentResourceId", "accountId", "scopeId", "region", "properties"],
            asset.EnumerateObject().Select(p => p.Name));
        Assert.Equal("web-cert", asset.GetProperty("name").GetString());
        Assert.Equal("Certificate", asset.GetProperty("kind").GetString());
        Assert.Equal("azure", asset.GetProperty("provider").GetString());
        Assert.Equal("Microsoft.KeyVault/vaults/certificates", asset.GetProperty("resourceType").GetString());
        Assert.Equal("/subscriptions/1/vaults/kv/certificates/web-cert", asset.GetProperty("resourceId").GetString());
        Assert.Equal("/subscriptions/1/vaults/kv", asset.GetProperty("parentResourceId").GetString());
        Assert.Equal("tenant-1", asset.GetProperty("accountId").GetString());
        Assert.Equal("/subscriptions/1", asset.GetProperty("scopeId").GetString());
        Assert.Equal("westus", asset.GetProperty("region").GetString());

        var certificate = properties.GetProperty("certificate");
        Assert.Equal(
            ["subject", "issuer", "serialNumber", "notBefore", "notAfter", "isCertificateAuthority", "sha256Thumbprint"],
            certificate.EnumerateObject().Select(p => p.Name));
        Assert.Equal("CN=web.example.test", certificate.GetProperty("subject").GetString());
        Assert.Equal("CN=Example Issuing CA", certificate.GetProperty("issuer").GetString());
        Assert.Equal("0A1B2C", certificate.GetProperty("serialNumber").GetString());
        Assert.Equal("2026-03-04T00:00:00Z", certificate.GetProperty("notBefore").GetString());
        Assert.Equal("2031-03-04T00:00:00Z", certificate.GetProperty("notAfter").GetString());
        Assert.Equal(JsonValueKind.False, certificate.GetProperty("isCertificateAuthority").ValueKind);
        Assert.Equal(new string('A', 64), certificate.GetProperty("sha256Thumbprint").GetString());

        var factors = properties.GetProperty("factors");
        Assert.Equal(2, factors.GetArrayLength());
        Assert.Equal(["name", "points", "reason"], factors[0].EnumerateObject().Select(p => p.Name));
        Assert.Equal("VulnerableAlgorithm", factors[0].GetProperty("name").GetString());
        Assert.Equal(JsonValueKind.Number, factors[0].GetProperty("points").ValueKind);
        Assert.Equal(40, factors[0].GetProperty("points").GetInt32());
        Assert.Equal("RSA-2048 can be broken.", factors[0].GetProperty("reason").GetString());
        Assert.Equal("AuthenticationExposure", factors[1].GetProperty("name").GetString());
        Assert.Equal(10, factors[1].GetProperty("points").GetInt32());
    }

    [Fact]
    public async Task A_certificate_authority_is_a_json_true_and_dates_with_another_offset_are_written_in_utc()
    {
        var certificate = Certificate(
            notBefore: new DateTimeOffset(2025, 1, 2, 3, 4, 5, TimeSpan.FromHours(2)),
            notAfter: new DateTimeOffset(2035, 6, 7, 0, 30, 10, TimeSpan.FromHours(-5)));
        using var document = await WriteAsync(OneFinding(Finding("a"), Asset("a", certificate: certificate)));

        var written = ResultOf(document).GetProperty("properties").GetProperty("certificate");
        Assert.Equal(JsonValueKind.True, written.GetProperty("isCertificateAuthority").ValueKind);
        Assert.Equal("2025-01-02T01:04:05Z", written.GetProperty("notBefore").GetString());
        Assert.Equal("2035-06-07T05:30:10Z", written.GetProperty("notAfter").GetString());
    }

    [Fact]
    public async Task Null_values_and_empty_lists_are_left_out_of_the_bags()
    {
        var asset = Asset("a", "n") with
        {
            Location = new AssetLocation { ProviderId = "azure", ResourceId = "r", ResourceType = "t" },
        };
        var finding = Finding("a") with { Factors = [] };
        var result = Result([asset], [finding]) with { Scopes = [Outcome(ScopeStatus.Completed, Scope("s", null))] };
        using var document = await WriteAsync(Report(result));

        var properties = ResultOf(document).GetProperty("properties");
        Assert.Equal(
            ["name", "kind", "provider", "resourceType", "resourceId"],
            properties.GetProperty("asset").EnumerateObject().Select(p => p.Name));
        Assert.False(properties.TryGetProperty("factors", out _));
        Assert.False(properties.TryGetProperty("certificate", out _));
        var scope = Run(document).GetProperty("properties").GetProperty("scopes")[0];
        Assert.Equal(
            ["provider", "kind", "id", "analyzer", "status", "resourcesExamined", "resourcesSkipped", "assetsFound"],
            scope.EnumerateObject().Select(p => p.Name));
    }

    [Fact]
    public async Task A_null_region_is_left_out_and_never_a_json_null()
    {
        var asset = Asset("a");
        asset = asset with { Location = asset.Location with { Region = null } };
        var bytes = await WriteBytesAsync(new SarifReportWriter(), OneFinding(Finding("a"), asset));

        Assert.DoesNotContain("null", Text(bytes), StringComparison.Ordinal);
        using var document = Parse(new SarifReportWriter(), bytes);
        Assert.False(ResultOf(document).GetProperty("properties").GetProperty("asset").TryGetProperty("region", out _));
    }

    [Fact]
    public async Task The_properties_of_an_asset_are_an_array_of_name_and_value_in_ordinal_order_of_the_key()
    {
        var asset = Asset("a") with
        {
            Properties = new Dictionary<string, string>
            {
                ["b"] = "2",
                ["a"] = "1",
                ["_x"] = "3",
                ["B"] = "4",
                ["Z"] = "5",
                ["k\":y"] = "quote \" and : colon",
                ["{0}"] = "[x](y)",
            },
        };
        using var document = await WriteAsync(OneFinding(Finding("a"), asset));

        var properties = ResultOf(document).GetProperty("properties").GetProperty("asset").GetProperty("properties");
        Assert.Equal(JsonValueKind.Array, properties.ValueKind);
        Assert.Equal(
            [("B", "4"), ("Z", "5"), ("_x", "3"), ("a", "1"), ("b", "2"), ("k\":y", "quote \" and : colon"), ("{0}", "[x](y)")],
            properties.EnumerateArray().Select(p => (p.GetProperty("name").GetString(), p.GetProperty("value").GetString())));
        Assert.Equal(["name", "value"], properties[0].EnumerateObject().Select(p => p.Name));
    }

    [Fact]
    public async Task An_asset_without_properties_has_no_properties_array()
    {
        using var document = await WriteAsync(OneFinding(Finding("a"), Asset("a")));

        Assert.False(ResultOf(document).GetProperty("properties").GetProperty("asset").TryGetProperty("properties", out _));
    }

    [Fact]
    public async Task The_property_bag_of_the_run_holds_the_status_the_counts_and_the_scopes()
    {
        var scope = Scope() with { AccountId = "acc", ParentId = "parent" };
        var result = FixedReport().Result with
        {
            Scopes =
            [
                Outcome(ScopeStatus.Failed, scope, "Boom"),
                Outcome(ScopeStatus.Partial, Scope("/s/2", "Second")) with { ResourcesExamined = 7, ResourcesSkipped = 3, AssetsFound = 5 },
            ],
        };
        using var document = await WriteAsync(new ScanReport(result, "0.1.0"));

        var properties = Run(document).GetProperty("properties");
        Assert.Equal(
            ["scanStatus", "assets", "findings", "skippedResources", "unresolvedTargets", "failedScopes", "milestonesAsOf", "milestones", "scopes", "weights"],
            properties.EnumerateObject().Select(p => p.Name));
        Assert.Equal("Partial", properties.GetProperty("scanStatus").GetString());
        Assert.Equal(1, properties.GetProperty("assets").GetInt32());
        Assert.Equal(2, properties.GetProperty("findings").GetInt32());
        Assert.Equal(1, properties.GetProperty("skippedResources").GetInt32());
        Assert.Equal(1, properties.GetProperty("unresolvedTargets").GetInt32());
        Assert.Equal(1, properties.GetProperty("failedScopes").GetInt32());
        Assert.Equal("2026-12-12", properties.GetProperty("milestonesAsOf").GetString());

        // The scope travels with the ID: every milestone of the catalog is in the run, with its scope.
        var milestones = properties.GetProperty("milestones");
        Assert.Equal(5, milestones.GetArrayLength());
        Assert.Equal(["id", "title", "scope", "kind", "date", "sources"], milestones[2].EnumerateObject().Select(p => p.Name));
        Assert.Equal("EO-14412-KEY-ESTABLISHMENT-2030", milestones[2].GetProperty("id").GetString());
        Assert.Equal("US federal high value assets and high-impact systems", milestones[2].GetProperty("scope").GetString());
        Assert.Equal("MigrateBy", milestones[2].GetProperty("kind").GetString());
        Assert.Equal("2030-12-31", milestones[2].GetProperty("date").GetString());
        Assert.Equal(2, milestones[2].GetProperty("sources").GetArrayLength());
        Assert.All(
            ["assets", "findings", "skippedResources", "unresolvedTargets", "failedScopes"],
            name => Assert.Equal(JsonValueKind.Number, properties.GetProperty(name).ValueKind));

        var scopes = properties.GetProperty("scopes");
        Assert.Equal(2, scopes.GetArrayLength());
        Assert.Equal(
            ["provider", "kind", "id", "displayName", "accountId", "parentId", "analyzer", "status", "resourcesExamined", "resourcesSkipped", "assetsFound", "errorCode"],
            scopes[0].EnumerateObject().Select(p => p.Name));
        Assert.Equal("azure", scopes[0].GetProperty("provider").GetString());
        Assert.Equal("subscription", scopes[0].GetProperty("kind").GetString());
        Assert.Equal("/subscriptions/1", scopes[0].GetProperty("id").GetString());
        Assert.Equal("Production", scopes[0].GetProperty("displayName").GetString());
        Assert.Equal("acc", scopes[0].GetProperty("accountId").GetString());
        Assert.Equal("parent", scopes[0].GetProperty("parentId").GetString());
        Assert.Equal("azure.keyvault.certificates", scopes[0].GetProperty("analyzer").GetString());
        Assert.Equal("Failed", scopes[0].GetProperty("status").GetString());
        Assert.Equal(12, scopes[0].GetProperty("resourcesExamined").GetInt32());
        Assert.Equal(1, scopes[0].GetProperty("resourcesSkipped").GetInt32());
        Assert.Equal(2, scopes[0].GetProperty("assetsFound").GetInt32());
        Assert.Equal("Boom", scopes[0].GetProperty("errorCode").GetString());
        Assert.Equal("/s/2", scopes[1].GetProperty("id").GetString());
        Assert.Equal("Partial", scopes[1].GetProperty("status").GetString());
        Assert.Equal(7, scopes[1].GetProperty("resourcesExamined").GetInt32());
        Assert.Equal(3, scopes[1].GetProperty("resourcesSkipped").GetInt32());
        Assert.Equal(5, scopes[1].GetProperty("assetsFound").GetInt32());
    }

    public static TheoryData<int, ScopeStatus[], int> FailedScopeCounts() => new()
    {
        { 3, [ScopeStatus.Failed, ScopeStatus.Partial, ScopeStatus.Completed], 1 },
        { 2, [], 0 },
        { 2, [ScopeStatus.Completed, ScopeStatus.Partial, ScopeStatus.Unknown, (ScopeStatus)99], 0 },
        { 0, [ScopeStatus.Failed, ScopeStatus.Failed, ScopeStatus.Completed, ScopeStatus.Failed], 3 },
    };

    [Theory]
    [MemberData(nameof(FailedScopeCounts))]
    public async Task The_run_counts_failed_scopes_and_skipped_resources_each_by_itself(int skipped, ScopeStatus[] statuses, int failed)
    {
        var result = Result(skipped: [.. Enumerable.Range(0, skipped).Select(i => Skipped("/skipped/" + i))]) with
        {
            Scopes = [.. statuses.Select((status, i) => Outcome(status, Scope("/s/" + i)))],
        };

        using var document = await WriteAsync(Report(result));

        var properties = Run(document).GetProperty("properties");
        Assert.Equal(failed, properties.GetProperty("failedScopes").GetInt32());
        Assert.Equal(skipped, properties.GetProperty("skippedResources").GetInt32());
        Assert.Equal(statuses.Length, properties.GetProperty("scopes").GetArrayLength());
    }

    [Fact]
    public async Task The_weights_hold_every_public_int_property_of_the_scoring_weights_with_its_value_and_nothing_else()
    {
        // Every weight gets a value of its own, so that a weight left out, swapped or invented shows.
        var weights = new ScoringWeights
        {
            VulnerableAlgorithm = 101,
            UnknownAlgorithm = 102,
            WeakenedAlgorithm = 103,
            TransitionalAlgorithm = 104,
            ConfidentialityExposure = 105,
            AuthenticationExposure = 106,
            CertificateAuthority = 107,
            ValidBeyondHorizon = 108,
            Expired = -109,
            HorizonYear = 110,
            CriticalThreshold = 111,
            HighThreshold = 112,
            MediumThreshold = 113,
            LowThreshold = 114,
        };
        var properties = typeof(ScoringWeights).GetProperties().Where(p => p.PropertyType == typeof(int) && p.GetMethod?.IsPublic == true).ToArray();
        using var document = await WriteAsync(Report(Result() with { Weights = weights }));

        var written = Run(document).GetProperty("properties").GetProperty("weights");
        Assert.Equal(14, properties.Length);
        Assert.Equal(properties.Select(p => p.Name).Order(StringComparer.Ordinal), written.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
        foreach (var property in properties)
        {
            Assert.Equal(JsonValueKind.Number, written.GetProperty(property.Name).ValueKind);
            Assert.Equal((int)property.GetValue(weights)!, written.GetProperty(property.Name).GetInt32());
        }
    }

    [Fact]
    public async Task An_empty_result_has_empty_results_and_a_valid_document()
    {
        using var document = await WriteAsync(Report(Result()));

        Assert.Equal(JsonValueKind.Array, Results(document).ValueKind);
        Assert.Equal(0, Results(document).GetArrayLength());
        Assert.True(Invocation(document).GetProperty("executionSuccessful").GetBoolean());
        Assert.Equal(JsonValueKind.Array, Notifications(document).ValueKind);
        Assert.Equal(0, Notifications(document).GetArrayLength());
        Assert.Equal(0, Run(document).GetProperty("properties").GetProperty("scopes").GetArrayLength());
        Assert.Equal("2030-01-01T00:00:00Z", Invocation(document).GetProperty("startTimeUtc").GetString());
        Assert.Equal("2030-01-01T00:01:00Z", Invocation(document).GetProperty("endTimeUtc").GetString());
    }

    [Fact]
    public async Task A_finding_with_every_string_null_still_gives_a_valid_result()
    {
        var finding = Finding("a") with
        {
            Id = null!,
            RuleId = null!,
            Title = null!,
            Description = null!,
            AssetId = null!,
            Factors = [new ScoreFactor { Name = null!, Points = 1, Reason = null! }],
        };
        using var document = await WriteAsync(OneFinding(finding));

        var result = ResultOf(document);
        Assert.Equal("Finding", result.GetProperty("message").GetProperty("text").GetString());
        Assert.Equal(1, result.GetProperty("properties").GetProperty("factors").GetArrayLength());
    }
}

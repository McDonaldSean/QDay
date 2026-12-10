// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using System.Text.Json.Nodes;

using Xunit.Sdk;

using static QDay.Reporting.Tests.JsonTestSupport;

namespace QDay.Reporting.Tests;

/// <summary>
/// The rules of the shape checkers are checked here: a document of the writer that passes is changed in one place and the checker must
/// refuse it, for the reason that is named. A checker that accepts everything would let every other test pass.
/// </summary>
public class ShapeCheckerSelfTests
{
    private static async Task<JsonNode> SarifAsync() =>
        JsonNode.Parse(Text(await WriteBytesAsync(new SarifReportWriter(), FixedReport())))!;

    private static async Task<JsonNode> CycloneDxAsync() =>
        JsonNode.Parse(Text(await WriteBytesAsync(CycloneDxTestSupport.Writer(), FixedReport())))!;

    private static JsonObject ToolComponent(JsonNode root) => root["metadata"]!["tools"]!["components"]![0]!.AsObject();

    private static JsonArray MetadataProperties(JsonNode root) => root["metadata"]!["properties"]!.AsArray();

    private static JsonObject Property(string name, string value) => new() { ["name"] = name, ["value"] = value };

    private static void VerifySarif(JsonNode root)
    {
        using var document = JsonDocument.Parse(root.ToJsonString());
        SarifShapeChecker.Verify(document.RootElement);
    }

    private static void VerifyCycloneDx(JsonNode root)
    {
        using var document = JsonDocument.Parse(root.ToJsonString());
        CycloneDxShapeChecker.Verify(document.RootElement);
    }

    private static void Refuses(Action verify, string reason)
    {
        var exception = Assert.ThrowsAny<XunitException>(verify);

        Assert.Contains(reason, exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_checkers_accept_the_documents_the_writers_write()
    {
        VerifySarif(await SarifAsync());
        VerifyCycloneDx(await CycloneDxAsync());
    }

    [Fact]
    public async Task The_tags_of_a_rule_are_an_array_of_distinct_strings()
    {
        var root = await SarifAsync();
        var properties = root["runs"]![0]!["tool"]!["driver"]!["rules"]![0]!["properties"]!;

        properties["tags"] = new JsonArray("security", "security");
        Refuses(() => VerifySarif(root), "not distinct");

        properties["tags"] = new JsonArray("security", 1);
        Refuses(() => VerifySarif(root), "expected a string");

        properties["tags"] = "security";
        Refuses(() => VerifySarif(root), "expected an array");

        properties["tags"] = new JsonArray("security", "cryptography");
        VerifySarif(root);
    }

    [Theory]
    [InlineData("2026-12-10T08:15:30Z\n")]
    [InlineData("2026-12-10T08:15:30")]
    [InlineData("2026-12-10 08:15:30Z")]
    [InlineData(" 2026-12-10T08:15:30Z")]
    public async Task The_date_of_a_sarif_invocation_must_match_the_pattern_to_its_very_end(string value)
    {
        var root = await SarifAsync();
        var invocation = root["runs"]![0]!["invocations"]![0]!;

        invocation["startTimeUtc"] = value;

        Refuses(() => VerifySarif(root), "does not match");
    }

    [Fact]
    public async Task A_date_of_the_form_of_the_pattern_is_accepted_in_sarif()
    {
        var root = await SarifAsync();

        root["runs"]![0]!["invocations"]![0]!["endTimeUtc"] = "2031-01-02T03:04:05Z";

        VerifySarif(root);
    }

    [Theory]
    [InlineData("2026-12-10T08:16:45Z\n")]
    [InlineData("2026-12-10T08:16:45")]
    public async Task The_timestamp_of_a_cyclonedx_document_must_match_the_pattern_to_its_very_end(string value)
    {
        var root = await CycloneDxAsync();

        root["metadata"]!["timestamp"] = value;

        Refuses(() => VerifyCycloneDx(root), "does not match");
    }

    [Fact]
    public async Task A_tool_version_of_1024_characters_is_accepted_and_of_1025_is_refused()
    {
        var root = await CycloneDxAsync();
        ToolComponent(root)["version"] = new string('v', 1024);
        VerifyCycloneDx(root);

        ToolComponent(root)["version"] = new string('v', 1025);
        Refuses(() => VerifyCycloneDx(root), "more than 1024 characters");
    }

    [Fact]
    public async Task A_tool_version_that_is_not_written_as_the_version_must_be_the_first_property_of_the_metadata()
    {
        var root = await CycloneDxAsync();
        var version = ToolComponent(root)["version"]!.GetValue<string>();
        ToolComponent(root).Remove("version");

        Refuses(() => VerifyCycloneDx(root), "qday:tool:version");

        MetadataProperties(root).Insert(0, Property("qday:tool:version", new string('v', 5000)));
        VerifyCycloneDx(root);

        MetadataProperties(root).RemoveAt(0);
        MetadataProperties(root).Add(Property("qday:tool:version", version));
        Refuses(() => VerifyCycloneDx(root), "not the first");

        MetadataProperties(root).RemoveAt(MetadataProperties(root).Count - 1);
        MetadataProperties(root).Insert(0, Property("qday:tool:version", version));
        MetadataProperties(root).Insert(0, Property("qday:tool:version", version));
        Refuses(() => VerifyCycloneDx(root), "more than once");
    }

    [Fact]
    public async Task A_tool_version_written_both_as_the_version_and_as_a_property_is_refused()
    {
        var root = await CycloneDxAsync();

        MetadataProperties(root).Insert(0, Property("qday:tool:version", "1.2.3"));

        Refuses(() => VerifyCycloneDx(root), "and not as both");
    }
}

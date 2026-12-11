// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;

using static QDay.Reporting.Tests.JsonTestSupport;
using static QDay.Reporting.Tests.SarifTestSupport;

namespace QDay.Reporting.Tests;

/// <summary>A value that someone else controls, in every place of the model: the document stays valid and the value comes back unchanged.</summary>
public class SarifHostileValueTests
{
    private const string R0 = "runs/0/results/0/";
    private const string R1 = "runs/0/results/1/";
    private const string Skipped = "runs/0/invocations/0/toolExecutionNotifications/1/";
    private const string Unresolved = "runs/0/invocations/0/toolExecutionNotifications/2/";
    private const string Failed = "runs/0/invocations/0/toolExecutionNotifications/3/";
    private const string Scope = "runs/0/properties/scopes/0/";

    // The places of the document where a value of the model is written unchanged. The second part of a pair says that the value is
    // left out of that place when it is empty (a location leaves out an empty name).
    private static readonly Dictionary<string, (string Path, bool OmitWhenEmpty)[]> Readers = new(StringComparer.Ordinal)
    {
        ["tool name"] = [("runs/0/tool/driver/name", false)],
        ["tool version"] = [("runs/0/tool/driver/version", false)],
        ["asset id"] = [(R0 + "properties/assetId", false)],
        ["asset name"] = [(R0 + "properties/asset/name", false), (R0 + "locations/0/logicalLocations/0/name", true)],
        ["provider id"] = [(R0 + "properties/asset/provider", false)],
        ["resource id"] = [(R0 + "properties/asset/resourceId", false)],
        ["resource type"] = [(R0 + "properties/asset/resourceType", false)],
        ["account id"] = [(R0 + "properties/asset/accountId", false)],
        ["scope id"] = [(R0 + "properties/asset/scopeId", false)],
        ["parent resource id"] = [(R0 + "properties/asset/parentResourceId", false)],
        ["region"] = [(R0 + "properties/asset/region", false)],
        ["subject"] = [(R0 + "properties/certificate/subject", false)],
        ["issuer"] = [(R0 + "properties/certificate/issuer", false)],
        ["serial number"] = [(R0 + "properties/certificate/serialNumber", false)],
        ["sha256 thumbprint"] = [(R0 + "properties/certificate/sha256Thumbprint", false)],
        ["property key"] = [(R0 + "properties/asset/properties/0/name", false)],
        ["property value"] = [(R0 + "properties/asset/properties/0/value", false)],
        ["finding id"] = [(R0 + "properties/findingId", false)],
        ["rule id"] = [(R0 + "ruleId", true)],
        ["title"] = [(R0 + "properties/title", false)],
        ["finding asset id"] = [(R1 + "properties/assetId", false), (R1 + "locations/0/logicalLocations/0/fullyQualifiedName", true)],
        ["factor name"] = [(R0 + "properties/factors/0/name", false)],
        ["factor reason"] = [(R0 + "properties/factors/0/reason", false)],
        ["skipped provider"] = [(Skipped + "properties/provider", false)],
        ["skipped resource id"] = [(Skipped + "properties/resourceId", false), (Skipped + "locations/0/logicalLocations/0/fullyQualifiedName", true)],
        ["skipped resource type"] = [(Skipped + "properties/resourceType", false)],
        ["skipped error code"] = [(Skipped + "properties/errorCode", false)],
        ["unresolved provider"] = [(Unresolved + "properties/provider", false)],
        ["unresolved kind"] = [(Unresolved + "properties/kind", false)],
        ["unresolved id"] = [(Unresolved + "properties/id", false)],
        ["unresolved error code"] = [(Unresolved + "properties/errorCode", false)],
        ["scope provider"] = [(Scope + "provider", false), (Failed + "properties/provider", false)],
        ["scope kind"] = [(Scope + "kind", false), (Failed + "properties/scopeKind", false)],
        ["scope id of scope"] = [(Scope + "id", false), (Failed + "properties/scopeId", false)],
        ["scope display name"] = [(Scope + "displayName", false)],
        ["scope account id"] = [(Scope + "accountId", false)],
        ["scope parent id"] = [(Scope + "parentId", false)],
        ["analyzer"] = [(Scope + "analyzer", false), (Failed + "properties/analyzer", false)],
        ["outcome error code"] = [(Scope + "errorCode", false), (Failed + "properties/errorCode", false)],
    };

    // The places that get every value: a string, the name of a property of the model, and the ID of the rule.
    private static readonly string[] EveryValueIn = ["subject", "property key", "rule id"];

    public static TheoryData<string, int> Cases() => HostileData.Cases(HostileData.Places, EveryValueIn);

    private static void CollectNames(JsonElement element, HashSet<string> names)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var property in element.EnumerateObject())
                {
                    names.Add(property.Name);
                    CollectNames(property.Value, names);
                }

                break;
            case JsonValueKind.Array:
                foreach (var child in element.EnumerateArray())
                {
                    CollectNames(child, names);
                }

                break;
            default:
                break;
        }
    }

    [Fact]
    public void Every_place_of_the_model_that_the_writer_writes_has_a_reader_or_is_known_to_be_left_out()
    {
        // These strings of the model are not written by the SARIF writer, or only inside a message that is cleaned.
        string[] notWrittenUnchanged = ["sha1 thumbprint", "subject alternative name", "key usage", "extended key usage", "description", "algorithm name"];

        var covered = Readers.Keys.Concat(notWrittenUnchanged).Order(StringComparer.Ordinal);

        Assert.Equal(HostileData.Places.Order(StringComparer.Ordinal), covered);
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public async Task A_value_in_one_place_keeps_the_document_valid_and_comes_back_unchanged_from_every_place_it_was_written_to(string place, int index)
    {
        var value = HostileData.Values[index];
        var report = HostileData.Build(place, value);
        var expected = Expected(value);
        var bytes = await WriteBytesAsync(new SarifReportWriter(), report);

        // Parses, passes the shape checker, is ASCII (all in Parse).
        using var document = Parse(new SarifReportWriter(), bytes);

        if (Readers.TryGetValue(place, out var readers))
        {
            foreach (var (path, omitWhenEmpty) in readers)
            {
                var actual = JsonShape.StringAt(document.RootElement, path);
                if (omitWhenEmpty && value.Length == 0)
                {
                    Assert.Null(actual);
                    continue;
                }

                Assert.True(expected == actual, $"{place}: {path}");
            }
        }
        else if (place == "algorithm name")
        {
            var name = Expected(report.Result.Findings[0].Algorithm.Algorithm.Name);
            Assert.True(name == JsonShape.StringAt(document.RootElement, R0 + "properties/algorithm"), place);
            Assert.True(name == JsonShape.StringAt(document.RootElement, R1 + "properties/algorithm"), place);
        }

        // No property name comes from data: the names of this document are those of a document with ordinary values.
        using var baseline = await WriteAsync(HostileData.Build(place, HostileData.Marker(place)));
        var known = new HashSet<string>(StringComparer.Ordinal);
        var found = new HashSet<string>(StringComparer.Ordinal);
        CollectNames(baseline.RootElement, known);
        CollectNames(document.RootElement, found);
        Assert.Empty(found.Except(known));
    }

    [Fact]
    public async Task The_same_hostile_value_in_every_place_at_once_gives_a_valid_ascii_document()
    {
        foreach (var value in HostileData.Values.Where(v => !string.IsNullOrWhiteSpace(v) && v.Length < 1000))
        {
            using var document = await WriteAsync(HostileData.BuildEverywhere(value));

            Assert.Equal(Expected(value), JsonShape.StringAt(document.RootElement, "runs/0/tool/driver/name"));
        }
    }

    [Fact]
    public async Task An_unpaired_surrogate_in_a_property_name_of_the_model_is_written_as_u_fffd_and_nothing_throws()
    {
        using var document = await WriteAsync(HostileData.Build("property key", "k\uD800"));

        Assert.Equal("k" + (char)0xFFFD, JsonShape.StringAt(document.RootElement, R0 + "properties/asset/properties/0/name"));
    }
}

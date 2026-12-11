// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;

using static QDay.Reporting.Tests.CycloneDxTestSupport;
using static QDay.Reporting.Tests.JsonTestSupport;

namespace QDay.Reporting.Tests;

/// <summary>A value that someone else controls, in every place of the model: the document stays valid and the value comes back unchanged.</summary>
public class CycloneDxHostileValueTests
{
    private const string PropertyPrefix = "qday:asset:property:";

    private sealed record Reader(Func<JsonElement, string?> Read, Func<string, string?>? Expect = null);

    // The components of the report of HostileData: [0] the asset, [1] its key, [2] the algorithm.
    private static Reader Path(string path, Func<string, string?>? expect = null) =>
        new(root => JsonShape.StringAt(root, path), expect);

    private static Reader AssetProperty(string name, Func<string, string?>? expect = null) =>
        new(root => Value(root.GetProperty("components")[0], name), expect);

    private static Reader MetadataProperty(string name) =>
        new(root => Value(root.GetProperty("metadata"), name));

    // A value that is empty is left out of the place: the property of the model is there, the value is written as an empty string, so
    // this is for the places that leave an empty value out.
    private static readonly Func<string, string?> NullWhenEmpty = value => value.Length == 0 ? null : Expected(value);

    private static readonly Dictionary<string, Reader[]> Readers = new(StringComparer.Ordinal)
    {
        ["tool name"] = [Path("metadata/tools/components/0/name")],
        // A version longer than the schema allows is not the version of the tool component but a property of the metadata.
        ["tool version"] =
        [
            Path("metadata/tools/components/0/version", value => value.Length > 1024 ? null : Expected(value)),
            new Reader(root => Value(root.GetProperty("metadata"), "qday:tool:version"), value => value.Length > 1024 ? Expected(value) : null),
        ],
        ["asset id"] = [AssetProperty("qday:asset:id")],
        ["asset name"] = [Path("components/0/name", value => value.Length == 0 ? HostileData.Marker("asset id") : Expected(value))],
        ["provider id"] = [AssetProperty("qday:location:provider")],
        ["resource id"] = [AssetProperty("qday:location:resourceId"), Path("components/0/evidence/occurrences/0/location", NullWhenEmpty)],
        ["resource type"] = [AssetProperty("qday:location:resourceType")],
        ["account id"] = [AssetProperty("qday:location:accountId")],
        ["scope id"] = [AssetProperty("qday:location:scopeId")],
        ["parent resource id"] = [AssetProperty("qday:location:parentResourceId")],
        ["region"] = [AssetProperty("qday:location:region")],
        ["subject"] = [Path("components/0/cryptoProperties/certificateProperties/subjectName")],
        ["issuer"] = [Path("components/0/cryptoProperties/certificateProperties/issuerName")],
        ["serial number"] = [AssetProperty("qday:certificate:serialNumber")],
        ["sha256 thumbprint"] = [AssetProperty("qday:certificate:sha256Thumbprint")],
        ["sha1 thumbprint"] = [AssetProperty("qday:certificate:sha1Thumbprint")],
        ["subject alternative name"] = [AssetProperty("qday:certificate:subjectAlternativeName")],
        ["key usage"] = [AssetProperty("qday:certificate:keyUsage")],
        ["extended key usage"] = [AssetProperty("qday:certificate:extendedKeyUsage")],
        ["property key"] = [new Reader(root => PropertyNameOf(root)?[PropertyPrefix.Length..])],
        ["property value"] = [new Reader(root => PropertyValueOf(root))],
        ["skipped resource id"] = [MetadataProperty("qday:scan:skippedResource")],
        ["unresolved id"] = [MetadataProperty("qday:scan:unresolvedTarget")],
        ["scope id of scope"] = [MetadataProperty("qday:scan:failedScope")],
    };

    // The strings of the model that the writer does not write; a document with a value there is the document with the marker.
    private static readonly string[] NotWritten =
    [
        "finding id", "rule id", "title", "description", "finding asset id", "factor name", "factor reason",
        "skipped provider", "skipped resource type", "skipped error code",
        "unresolved provider", "unresolved kind", "unresolved error code",
        "scope provider", "scope kind", "scope display name", "scope account id", "scope parent id", "analyzer", "outcome error code",
    ];

    // The algorithm name is the name of the algorithm and of the key components and, in the model, the curve (EC-<curve> and <curve>).
    private const string AlgorithmPlace = "algorithm name";

    // The places that get every value: a string, the key of a property, and the name that the names of three components are built from.
    private static readonly string[] EveryValueIn = ["subject", "property key", AlgorithmPlace];

    public static TheoryData<string, int> Cases() => HostileData.Cases(HostileData.Places, EveryValueIn);

    private static string? PropertyNameOf(JsonElement root) =>
        PropertyNames(root.GetProperty("components")[0]).SingleOrDefault(name => name.StartsWith(PropertyPrefix, StringComparison.Ordinal));

    private static string? PropertyValueOf(JsonElement root)
    {
        var name = PropertyNameOf(root);
        return name is null ? null : Value(root.GetProperty("components")[0], name);
    }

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
    public void Every_place_of_the_model_has_a_reader_or_is_known_not_to_be_written()
    {
        var covered = Readers.Keys.Concat(NotWritten).Append(AlgorithmPlace).Order(StringComparer.Ordinal);

        Assert.Equal(HostileData.Places.Order(StringComparer.Ordinal), covered);
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public async Task A_value_in_one_place_keeps_the_document_valid_and_comes_back_unchanged_from_every_place_it_was_written_to(string place, int index)
    {
        var value = HostileData.Values[index];
        var report = HostileData.Build(place, value);
        var bytes = await BytesAsync(report);

        // Parses, passes the shape checker and the checks of the references, is ASCII (all in Parse).
        using var document = Parse(Writer(), bytes);

        if (Readers.TryGetValue(place, out var readers))
        {
            foreach (var reader in readers)
            {
                var expected = reader.Expect is null ? Expected(value) : reader.Expect(value);
                var actual = reader.Read(document.RootElement);
                Assert.True(expected == actual, $"{place}: expected {expected?.Length} characters, found {actual?.Length}");
            }
        }
        else if (place == AlgorithmPlace)
        {
            var algorithm = report.Result.Assets[0].Algorithms[0].Algorithm;
            var name = Expected(algorithm.Name);
            Assert.True(name == JsonShape.StringAt(document.RootElement, "components/1/name"), "key component");
            Assert.True(name == JsonShape.StringAt(document.RootElement, "components/2/name"), "algorithm component");
            Assert.True(
                Expected(algorithm.ParameterSet!) == JsonShape.StringAt(document.RootElement, "components/2/cryptoProperties/algorithmProperties/curve"),
                "curve");
        }
        else
        {
            using var baseline = await WriteAsync(HostileData.Build(place, HostileData.Marker(place)));
            Assert.True(baseline.RootElement.GetRawText() == document.RootElement.GetRawText(), place + " is written but the model says it is not");
        }

        // No property name comes from data: the names of this document are those of a document with ordinary values.
        using var ordinary = await WriteAsync(HostileData.Build(place, HostileData.Marker(place)));
        var known = new HashSet<string>(StringComparer.Ordinal);
        var found = new HashSet<string>(StringComparer.Ordinal);
        CollectNames(ordinary.RootElement, known);
        CollectNames(document.RootElement, found);
        Assert.Empty(found.Except(known));
    }

    [Fact]
    public async Task The_same_hostile_value_in_every_place_at_once_gives_a_valid_ascii_document()
    {
        foreach (var value in HostileData.Values.Where(v => !string.IsNullOrWhiteSpace(v) && v.Length < 1000))
        {
            using var document = await WriteAsync(HostileData.BuildEverywhere(value));

            Assert.Equal(Expected(value), JsonShape.StringAt(document.RootElement, "metadata/tools/components/0/name"));
        }
    }

    [Fact]
    public async Task An_unpaired_surrogate_in_the_key_of_a_property_of_the_model_is_written_as_u_fffd_and_nothing_throws()
    {
        using var document = await WriteAsync(HostileData.Build("property key", "k\uD800"));

        Assert.Equal(PropertyPrefix + "k" + (char)0xFFFD, PropertyNameOf(document.RootElement));
    }

    [Fact]
    public async Task The_text_of_a_value_is_not_cleaned_for_people_but_written_unchanged()
    {
        const string Hostile = "a\u202Eb{0}[x](y)\u200Bc";

        using var document = await WriteAsync(HostileData.Build("subject", Hostile));

        Assert.Equal(Hostile, JsonShape.StringAt(document.RootElement, "components/0/cryptoProperties/certificateProperties/subjectName"));
        var text = Text(await BytesAsync(HostileData.Build("subject", Hostile)));
        Assert.Contains("a\\u202Eb{0}[x](y)\\u200Bc", text, StringComparison.Ordinal);
    }
}

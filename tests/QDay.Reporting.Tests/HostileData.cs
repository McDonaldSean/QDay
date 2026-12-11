// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Algorithms;
using QDay.Core.Model;

using static QDay.Reporting.Tests.CsvTestSupport;
using static QDay.Reporting.Tests.JsonTestSupport;

namespace QDay.Reporting.Tests;

/// <summary>The hostile values and the places of the model they are put in, for the tests of every JSON writer.</summary>
internal static class HostileData
{
    private static readonly string TagSentence = string.Concat("hidden message".Select(c => char.ConvertFromUtf32(0xE0000 + c)));

    private const string Script = "</script><script>alert(1)</script>";

    private const string SurrogatesBetweenLetters = "a\uD800b\uDC00c";

    private const string BracesAndHiddenCharacters = "{{}}[]\u2029\u200B";

    private static readonly string Long = new('a', 100_000);

    /// <summary>The values. A theory takes the index, because a lone surrogate or 100,000 characters do not survive being test data.</summary>
    public static readonly string[] Values =
    [
        "\"",
        "\\",
        Script,
        "\r\n",
        "\t",
        "\u0000",
        "\u001B",
        "\u0085",
        "\u2028",
        "\u202Eabc",
        TagSentence,
        "\uFE0F",
        "{0}",
        "{",
        "}}",
        "[click](https://example.invalid)",
        "](",
        "\uD800",
        "\uDC00",
        Long,
        string.Empty,
        " ",
        "\uD83D\uDE00",
        SurrogatesBetweenLetters,
        BracesAndHiddenCharacters,
    ];

    /// <summary>
    /// The values that every place gets, because what a writer does with them can depend on the place: a quote and markup, unpaired
    /// surrogates, braces and brackets with hidden characters, a very long value, an empty one and white space.
    /// </summary>
    private static readonly string[] InEveryPlace = ["\"", Script, SurrogatesBetweenLetters, BracesAndHiddenCharacters, Long, string.Empty, " "];

    /// <summary>Every string of the model that a writer writes. The place names are the keys of <see cref="Build"/>.</summary>
    public static readonly string[] Places =
    [
        "tool name", "tool version",
        "asset id", "asset name", "provider id", "resource id", "resource type", "account id", "scope id", "parent resource id", "region",
        "subject", "issuer", "serial number", "sha256 thumbprint", "sha1 thumbprint", "subject alternative name", "key usage", "extended key usage",
        "property key", "property value",
        "finding id", "rule id", "title", "description", "finding asset id", "factor name", "factor reason", "algorithm name",
        "skipped provider", "skipped resource id", "skipped resource type", "skipped error code",
        "unresolved provider", "unresolved kind", "unresolved id", "unresolved error code",
        "scope provider", "scope kind", "scope id of scope", "scope display name", "scope account id", "scope parent id", "analyzer", "outcome error code",
    ];

    /// <summary>A name or a version of the tool must not be white space, and a curve must not be: the model refuses it, so no test puts it there.</summary>
    public static bool IsPossible(string place, string value) =>
        !(place is "tool name" or "tool version" or "algorithm name") || !string.IsNullOrWhiteSpace(value);

    /// <summary>
    /// The theory data: a place and the index of a value. It is not every value in every place. The places of
    /// <paramref name="everyValueIn"/> get every value, and every other place gets the values of <see cref="InEveryPlace"/>. A writer
    /// cleans and encodes a value with code that all of its places share: one place shows what that code does with each value, and the
    /// few values in every place show that the place uses it.
    /// </summary>
    public static TheoryData<string, int> Cases(IEnumerable<string> places, string[] everyValueIn, Func<string, bool>? keep = null)
    {
        var all = places.ToList();
        var unknown = everyValueIn.Except(all, StringComparer.Ordinal).ToList();
        if (unknown.Count > 0)
        {
            throw new ArgumentException("Not a place: " + string.Join(", ", unknown), nameof(everyValueIn));
        }

        var data = new TheoryData<string, int>();
        foreach (var place in all)
        {
            var everyValue = everyValueIn.Contains(place, StringComparer.Ordinal);
            for (var i = 0; i < Values.Length; i++)
            {
                var value = Values[i];
                if ((everyValue || InEveryPlace.Contains(value, StringComparer.Ordinal)) && IsPossible(place, value) && (keep is null || keep(value)))
                {
                    data.Add(place, i);
                }
            }
        }

        return data;
    }

    /// <summary>The name of the marker an ordinary place holds.</summary>
    public static string Marker(string place) => "m:" + place;

    /// <summary>
    /// Builds a report that holds the value in the one place and a marker (its own text) in every other place. The first finding is
    /// about an asset that is found and has certificate details, the second about one that is missing; there is one skipped resource,
    /// one unresolved target and one failed scope.
    /// </summary>
    public static ScanReport Build(string place, string value) => BuildFrom(p => p == place ? value : Marker(p));

    /// <summary>Builds the report of <see cref="Build(string, string)"/> with the same value in every place. The value must not be white space.</summary>
    public static ScanReport BuildEverywhere(string value) => BuildFrom(_ => value);

    private static ScanReport BuildFrom(Func<string, string> pick)
    {
        string V(string place) => pick(place);

        var certificate = Certificate(V("subject")) with
        {
            Issuer = V("issuer"),
            SerialNumber = V("serial number"),
            Sha256Thumbprint = V("sha256 thumbprint"),
            Sha1Thumbprint = V("sha1 thumbprint"),
            SubjectAlternativeNames = [V("subject alternative name")],
            KeyUsages = [V("key usage")],
            ExtendedKeyUsages = [V("extended key usage")],
        };
        var algorithm = new AlgorithmUse { Algorithm = AlgorithmCatalog.EllipticCurve(V("algorithm name")), Role = AlgorithmRole.PublicKey };
        var asset = new CryptoAsset
        {
            Id = V("asset id"),
            Kind = CryptoAssetKind.Certificate,
            Name = V("asset name"),
            Location = new AssetLocation
            {
                ProviderId = V("provider id"),
                ResourceId = V("resource id"),
                ResourceType = V("resource type"),
                AccountId = V("account id"),
                ScopeId = V("scope id"),
                ParentResourceId = V("parent resource id"),
                Region = V("region"),
            },
            Algorithms = [algorithm],
            Certificate = certificate,
            Properties = new Dictionary<string, string> { [V("property key")] = V("property value") },
        };
        var found = Finding(V("asset id"), V("rule id"), 80, V("title")) with
        {
            Id = V("finding id"),
            Description = V("description"),
            Algorithm = algorithm,
            Factors = [new ScoreFactor { Name = V("factor name"), Points = 5, Reason = V("factor reason") }],
        };
        var missing = Finding(V("finding asset id"), "QDAY1009", 10, "Other") with { Algorithm = algorithm };
        var skipped = new SkippedResource
        {
            ProviderName = V("skipped provider"),
            ResourceId = V("skipped resource id"),
            ResourceType = V("skipped resource type"),
            Reason = SkipReason.Forbidden,
            ErrorCode = V("skipped error code"),
        };
        var unresolved = new UnresolvedTarget
        {
            ProviderName = V("unresolved provider"),
            Kind = V("unresolved kind"),
            Id = V("unresolved id"),
            Reason = SkipReason.NotFound,
            ErrorCode = V("unresolved error code"),
        };
        var scope = new ScanScope
        {
            ProviderName = V("scope provider"),
            Kind = V("scope kind"),
            Id = V("scope id of scope"),
            DisplayName = V("scope display name"),
            AccountId = V("scope account id"),
            ParentId = V("scope parent id"),
        };
        var outcome = Outcome(ScopeStatus.Failed, scope, V("outcome error code")) with { AnalyzerId = V("analyzer") };
        var result = Result([asset], [found, missing], [skipped], [unresolved]) with { Status = ScanStatus.Partial, Scopes = [outcome] };
        return new ScanReport(result, V("tool version"), V("tool name"));
    }
}

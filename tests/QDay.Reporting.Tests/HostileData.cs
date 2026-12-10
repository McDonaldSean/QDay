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

    /// <summary>The values. A theory takes the index, because a lone surrogate or 100,000 characters do not survive being test data.</summary>
    public static readonly string[] Values =
    [
        "\"",
        "\\",
        "</script><script>alert(1)</script>",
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
        new string('a', 100_000),
        string.Empty,
        " ",
        "\uD83D\uDE00",
        "a\uD800b\uDC00c",
        "{{}}[]\u2029\u200B",
    ];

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

    /// <summary>The theory data: the place and the index of the value.</summary>
    public static TheoryData<string, int> Cases(IEnumerable<string>? places = null)
    {
        var data = new TheoryData<string, int>();
        foreach (var place in places ?? Places)
        {
            for (var i = 0; i < Values.Length; i++)
            {
                if (IsPossible(place, Values[i]))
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

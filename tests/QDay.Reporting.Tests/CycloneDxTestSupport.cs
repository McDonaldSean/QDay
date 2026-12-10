// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Reflection;
using System.Text.Json;

using QDay.Core.Algorithms;
using QDay.Core.Model;

using static QDay.Reporting.Tests.CsvTestSupport;
using static QDay.Reporting.Tests.JsonTestSupport;

namespace QDay.Reporting.Tests;

internal static class CycloneDxTestSupport
{
    public static readonly Guid FixedSerial = new("11111111-2222-4333-8444-555555555555");

    public const string FixedSerialText = "urn:uuid:11111111-2222-4333-8444-555555555555";

    /// <summary>A writer that always uses the fixed serial number.</summary>
    public static CycloneDxReportWriter Writer() => new(() => FixedSerial);

    /// <summary>Writes a report with the fixed serial number, checks the bytes, the shape and the references (all in <see cref="JsonTestSupport.Parse"/>) and parses it.</summary>
    public static Task<JsonDocument> WriteAsync(ScanReport report) => WriteAndParseAsync(Writer(), report);

    public static Task<byte[]> BytesAsync(ScanReport report) => WriteBytesAsync(Writer(), report);

    public static AlgorithmUse Use(CryptoAlgorithm algorithm, AlgorithmRole role) => new() { Algorithm = algorithm, Role = role };

    /// <summary>An asset of a kind with uses and, for a certificate, details with thumbprints that fit.</summary>
    public static CryptoAsset AssetOf(string id, CryptoAssetKind kind, params AlgorithmUse[] uses) =>
        Asset(id, "name-" + id, kind == CryptoAssetKind.Certificate ? FittingCertificate() : null) with { Kind = kind, Algorithms = uses };

    public static CertificateDetails FittingCertificate() => Certificate() with
    {
        Sha256Thumbprint = new string('a', 64),
        Sha1Thumbprint = new string('B', 40),
    };

    /// <summary>A certificate with a public key and a signature, in the usual order.</summary>
    public static CryptoAsset CertificateAsset(string id, CryptoAlgorithm key, CryptoAlgorithm signature) =>
        AssetOf(id, CryptoAssetKind.Certificate, Use(key, AlgorithmRole.PublicKey), Use(signature, AlgorithmRole.Signature));

    public static ScanReport ReportOf(params CryptoAsset[] assets) => Report(Result(assets));

    public static JsonElement Components(JsonDocument document) => document.RootElement.GetProperty("components");

    public static JsonElement Dependencies(JsonDocument document) => document.RootElement.GetProperty("dependencies");

    public static string[] References(JsonDocument document) =>
        [.. Components(document).EnumerateArray().Select(c => c.GetProperty("bom-ref").GetString()!)];

    public static JsonElement Component(JsonDocument document, string reference) =>
        Components(document).EnumerateArray().Single(c => c.GetProperty("bom-ref").GetString() == reference);

    public static JsonElement Dependency(JsonDocument document, string reference) =>
        Dependencies(document).EnumerateArray().Single(d => d.GetProperty("ref").GetString() == reference);

    public static string[] DependsOn(JsonDocument document, string reference) =>
        Dependency(document, reference).TryGetProperty("dependsOn", out var list) ? [.. list.EnumerateArray().Select(e => e.GetString()!)] : [];

    public static JsonElement Crypto(JsonElement component) => component.GetProperty("cryptoProperties");

    public static JsonElement AlgorithmProperties(JsonElement component) => Crypto(component).GetProperty("algorithmProperties");

    /// <summary>The algorithm components of the document, in order.</summary>
    public static JsonElement[] AlgorithmComponents(JsonDocument document) =>
        [.. Components(document).EnumerateArray().Where(c => Crypto(c).GetProperty("assetType").GetString() == "algorithm")];

    /// <summary>The values of the properties with a name, in order.</summary>
    public static string[] Values(JsonElement owner, string name) =>
        owner.TryGetProperty("properties", out var list)
            ? [.. list.EnumerateArray().Where(p => p.GetProperty("name").GetString() == name).Select(p => p.GetProperty("value").GetString()!)]
            : [];

    /// <summary>The names of the properties of an object, in order.</summary>
    public static string[] PropertyNames(JsonElement owner) =>
        owner.TryGetProperty("properties", out var list) ? [.. list.EnumerateArray().Select(p => p.GetProperty("name").GetString()!)] : [];

    /// <summary>The value of a property that occurs at most once, or null.</summary>
    public static string? Value(JsonElement owner, string name) => Values(owner, name).SingleOrDefault();

    /// <summary>The names of the properties of an element, in order.</summary>
    public static string[] Names(JsonElement element) => [.. element.EnumerateObject().Select(p => p.Name)];

    /// <summary>The algorithm that the catalog gives for a name (<c>TryGetByName</c>).</summary>
    public static CryptoAlgorithm Named(string name)
    {
        Assert.True(AlgorithmCatalog.TryGetByName(name, out var algorithm), name);
        return algorithm;
    }

    private static readonly ConstructorInfo AlgorithmConstructor =
        typeof(CryptoAlgorithm).GetConstructors(BindingFlags.Instance | BindingFlags.NonPublic).Single(c => c.GetParameters().Length == 8);

    /// <summary>
    /// An algorithm that the catalog does not give: the constructor is internal and the tests call it through reflection, so that a family
    /// that the catalog has no entry for (a composite signature), a name that is null or empty or a family outside the enum can be tested.
    /// </summary>
    public static CryptoAlgorithm Make(
        string? name,
        AlgorithmFamily family,
        QuantumSafety safety = QuantumSafety.Unknown,
        int? keySizeBits = null,
        string? parameterSet = null,
        string? hashAlgorithm = null,
        string? oid = null,
        string? safetyReason = "reason") =>
        (CryptoAlgorithm)AlgorithmConstructor.Invoke([name, family, safety, safetyReason, keySizeBits, parameterSet, hashAlgorithm, oid]);
}

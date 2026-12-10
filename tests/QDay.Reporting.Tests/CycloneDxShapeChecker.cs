// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;

using static QDay.Reporting.Tests.JsonShape;

namespace QDay.Reporting.Tests;

/// <summary>
/// The shape of a CycloneDX 1.6 document as the writer writes it, taken from the official schema, and the rules between its parts: every
/// reference points at a component, no two components share a reference and the dependencies list every component once, in order. It has its
/// own lists.
/// </summary>
internal static class CycloneDxShapeChecker
{
    // \z and not $: in a .NET pattern, $ also matches before a final line feed, which the schema (an ECMA pattern) does not accept.
    private const string DatePattern = @"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\z";
    private const string SerialPattern = @"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z";
    private const string HashPattern = @"^([a-fA-F0-9]{40}|[a-fA-F0-9]{64})\z";

    private static readonly string[] AssetTypes = ["algorithm", "certificate", "protocol", "related-crypto-material"];

    private static readonly string[] Primitives =
        ["drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf", "key-agree", "kem", "ae", "combiner", "other", "unknown"];

    private static readonly Check Property = Obj(Req("name", Str), Req("value", Str));

    private static readonly Check Hash = Obj(Req("alg", OneOf("SHA-256", "SHA-1")), Req("content", Matches(HashPattern)));

    private static readonly Check AlgorithmProperties = Obj(
        Req("primitive", OneOf(Primitives)),
        Opt("parameterSetIdentifier", Str),
        Opt("curve", Str),
        Opt("nistQuantumSecurityLevel", Int(0, 6)));

    private static readonly Check CertificateProperties = Obj(
        Opt("subjectName", Str),
        Opt("issuerName", Str),
        Opt("notValidBefore", Matches(DatePattern)),
        Opt("notValidAfter", Matches(DatePattern)),
        Opt("signatureAlgorithmRef", NonEmptyStr),
        Opt("subjectPublicKeyRef", NonEmptyStr),
        Req("certificateFormat", Const("X.509")));

    private static readonly Check RelatedCryptoMaterialProperties = Obj(
        Req("type", OneOf("public-key", "key", "unknown")),
        Opt("algorithmRef", NonEmptyStr),
        Opt("size", Int()));

    private static readonly Check ProtocolProperties = Obj(
        Req("type", Const("unknown")),
        Opt("cryptoRefArray", Arr(NonEmptyStr, nonEmpty: true)));

    private static readonly Check CryptoPropertiesShape = Obj(
        Req("assetType", OneOf(AssetTypes)),
        Opt("algorithmProperties", AlgorithmProperties),
        Opt("certificateProperties", CertificateProperties),
        Opt("protocolProperties", ProtocolProperties),
        Opt("relatedCryptoMaterialProperties", RelatedCryptoMaterialProperties),
        Opt("oid", Str));

    // Exactly the one object that matches the asset type, and an oid only with an algorithm.
    private static readonly Check CryptoProperties = (element, path) =>
    {
        CryptoPropertiesShape(element, path);
        var matching = element.GetProperty("assetType").GetString() switch
        {
            "algorithm" => "algorithmProperties",
            "certificate" => "certificateProperties",
            "protocol" => "protocolProperties",
            _ => "relatedCryptoMaterialProperties",
        };
        foreach (var name in new[] { "algorithmProperties", "certificateProperties", "protocolProperties", "relatedCryptoMaterialProperties" })
        {
            if (element.TryGetProperty(name, out _) != (name == matching))
            {
                Fail(path, name == matching ? $"the object '{name}' is missing" : $"the object '{name}' does not match the asset type");
            }
        }

        if (element.TryGetProperty("oid", out _) && matching != "algorithmProperties")
        {
            Fail(path, "an oid without an algorithm");
        }
    };

    private static readonly Check Component = Obj(
        Req("type", Const("cryptographic-asset")),
        Req("bom-ref", NonEmptyStr),
        Req("name", Str),
        Opt("hashes", Arr(Hash)),
        Opt("evidence", Obj(Req("occurrences", Arr(Obj(Req("location", Str)))))),
        Req("cryptoProperties", CryptoProperties),
        Opt("properties", Arr(Property, nonEmpty: true)));

    private static readonly Check Dependency = Obj(
        Req("ref", NonEmptyStr),
        Opt("dependsOn", Arr(NonEmptyStr, nonEmpty: true, distinct: true)));

    // The schema allows a version of at most 1,024 characters (it counts code points; this counts UTF-16 code units, the safe side).
    private const int MaxVersionLength = 1024;

    private const string ToolVersionProperty = "qday:tool:version";

    private static readonly Check ToolVersion = (element, path) =>
    {
        Str(element, path);
        if (element.GetString()!.Length > MaxVersionLength)
        {
            Fail(path, $"the version has more than {MaxVersionLength} characters");
        }
    };

    private static readonly Check Metadata = Obj(
        Req("timestamp", Matches(DatePattern)),
        Req("lifecycles", Arr(Obj(Req("phase", Const("discovery"))), exactly: 1)),
        Req("tools", Obj(Req("components", Arr(Obj(Req("type", Const("application")), Req("name", Str), Opt("version", ToolVersion)), exactly: 1)))),
        Req("properties", Arr(Property)));

    private static readonly Check Bom = Obj(
        Req("$schema", Const("http://cyclonedx.org/schema/bom-1.6.schema.json")),
        Req("bomFormat", Const("CycloneDX")),
        Req("specVersion", Const("1.6")),
        Req("serialNumber", Matches(SerialPattern)),
        Req("version", Int(1, 1)),
        Req("metadata", Metadata),
        Req("components", Arr(Component)),
        Req("dependencies", Arr(Dependency)),
        Req("compositions", Arr(Obj(Req("aggregate", OneOf("incomplete", "unknown"))), exactly: 1)));

    /// <summary>Checks the shape of a document and the rules between its parts.</summary>
    public static void Verify(JsonElement root)
    {
        Bom(root, string.Empty);

        // A tool version that is too long for the schema is not the version of the tool component but the first property of the metadata.
        // It is in exactly one of the two places: a report always has a version, because its constructor refuses one without.
        var metadata = root.GetProperty("metadata");
        var hasVersion = metadata.GetProperty("tools").GetProperty("components")[0].TryGetProperty("version", out _);
        var properties = metadata.GetProperty("properties");
        var versionProperties = properties.EnumerateArray().Where(p => p.GetProperty("name").GetString() == ToolVersionProperty).ToArray();
        if (hasVersion == (versionProperties.Length > 0))
        {
            Fail("metadata", $"the tool version must be written as 'version' or as the property '{ToolVersionProperty}', and not as both");
        }

        if (versionProperties.Length > 1 || (versionProperties.Length == 1 && properties[0].GetProperty("name").GetString() != ToolVersionProperty))
        {
            Fail("metadata/properties", $"the property '{ToolVersionProperty}' occurs more than once or is not the first one");
        }

        var components = root.GetProperty("components");
        var byReference = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var component in components.EnumerateArray())
        {
            var reference = component.GetProperty("bom-ref").GetString()!;
            if (!byReference.TryAdd(reference, component))
            {
                Fail("components", $"two components share the reference '{reference}'");
            }
        }

        var dependencies = root.GetProperty("dependencies");
        var expected = components.EnumerateArray().Select(c => c.GetProperty("bom-ref").GetString()!).ToArray();
        var actual = dependencies.EnumerateArray().Select(d => d.GetProperty("ref").GetString()!).ToArray();
        if (!expected.AsSpan().SequenceEqual(actual))
        {
            Fail("dependencies", "the dependencies are not one entry for each component, in the order of the components: " + string.Join(", ", actual));
        }

        foreach (var dependency in dependencies.EnumerateArray())
        {
            if (dependency.TryGetProperty("dependsOn", out var dependsOn))
            {
                foreach (var target in dependsOn.EnumerateArray())
                {
                    Resolve(byReference, target.GetString()!, "dependsOn");
                }
            }
        }

        foreach (var component in components.EnumerateArray())
        {
            var crypto = component.GetProperty("cryptoProperties");
            if (crypto.TryGetProperty("certificateProperties", out var certificate))
            {
                CheckReference(byReference, certificate, "signatureAlgorithmRef", "algorithm", null);
                CheckReference(byReference, certificate, "subjectPublicKeyRef", "related-crypto-material", "public-key");
            }

            if (crypto.TryGetProperty("relatedCryptoMaterialProperties", out var material))
            {
                CheckReference(byReference, material, "algorithmRef", "algorithm", null);
            }

            if (crypto.TryGetProperty("protocolProperties", out var protocol) && protocol.TryGetProperty("cryptoRefArray", out var array))
            {
                foreach (var target in array.EnumerateArray())
                {
                    AssertAssetType(Resolve(byReference, target.GetString()!, "cryptoRefArray"), "algorithm", "cryptoRefArray");
                }
            }
        }
    }

    private static JsonElement Resolve(Dictionary<string, JsonElement> byReference, string reference, string where)
    {
        if (!byReference.TryGetValue(reference, out var component))
        {
            Fail(where, $"the reference '{reference}' is not the bom-ref of a component");
        }

        return component;
    }

    private static void AssertAssetType(JsonElement component, string assetType, string where)
    {
        if (component.GetProperty("cryptoProperties").GetProperty("assetType").GetString() != assetType)
        {
            Fail(where, $"the reference points at a component that is not of the asset type {assetType}");
        }
    }

    private static void CheckReference(Dictionary<string, JsonElement> byReference, JsonElement owner, string name, string assetType, string? materialType)
    {
        if (!owner.TryGetProperty(name, out var value))
        {
            return;
        }

        var target = Resolve(byReference, value.GetString()!, name);
        AssertAssetType(target, assetType, name);
        if (materialType is not null
            && target.GetProperty("cryptoProperties").GetProperty("relatedCryptoMaterialProperties").GetProperty("type").GetString() != materialType)
        {
            Fail(name, $"the reference does not point at a {materialType}");
        }
    }
}

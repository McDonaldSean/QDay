// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Algorithms;
using QDay.Core.Model;

using static QDay.Reporting.Tests.CsvTestSupport;
using static QDay.Reporting.Tests.CycloneDxTestSupport;

namespace QDay.Reporting.Tests;

/// <summary>The algorithm components: which pairs are one component, the primitive, the parameter set, the curve and the security level.</summary>
public class CycloneDxAlgorithmTests
{
    private static readonly CryptoAlgorithm Rsa2048 = AlgorithmCatalog.Rsa(2048);
    private static readonly CryptoAlgorithm Sha256WithRsa = AlgorithmCatalog.FromSignatureOid("1.2.840.113549.1.1.11");

    // The table of the brief written out: the primitive of a family, and for two families a different one for some roles.
    private static readonly (AlgorithmFamily Family, string Otherwise, AlgorithmRole[] Special, string SpecialPrimitive)[] PrimitiveTable =
    [
        (AlgorithmFamily.Rsa, "pke", [AlgorithmRole.Signature], "signature"),
        (AlgorithmFamily.EllipticCurve, "signature", [AlgorithmRole.KeyExchange, AlgorithmRole.Encryption, AlgorithmRole.KeyWrap], "key-agree"),
        (AlgorithmFamily.Dsa, "signature", [], string.Empty),
        (AlgorithmFamily.EdDsa, "signature", [], string.Empty),
        (AlgorithmFamily.MlDsa, "signature", [], string.Empty),
        (AlgorithmFamily.SlhDsa, "signature", [], string.Empty),
        (AlgorithmFamily.Lms, "signature", [], string.Empty),
        (AlgorithmFamily.Xmss, "signature", [], string.Empty),
        (AlgorithmFamily.DiffieHellman, "key-agree", [], string.Empty),
        (AlgorithmFamily.MontgomeryDh, "key-agree", [], string.Empty),
        (AlgorithmFamily.MlKem, "kem", [], string.Empty),
        (AlgorithmFamily.HybridKeyExchange, "combiner", [], string.Empty),
        (AlgorithmFamily.CompositeSignature, "combiner", [], string.Empty),
        (AlgorithmFamily.Aes, "block-cipher", [], string.Empty),
        (AlgorithmFamily.TripleDes, "block-cipher", [], string.Empty),
        (AlgorithmFamily.ChaCha20, "stream-cipher", [], string.Empty),
        (AlgorithmFamily.Unknown, "unknown", [], string.Empty),
    ];

    private static string ExpectedPrimitive(AlgorithmFamily family, AlgorithmRole role)
    {
        foreach (var row in PrimitiveTable)
        {
            if (row.Family == family)
            {
                return row.Special.Contains(role) ? row.SpecialPrimitive : row.Otherwise;
            }
        }

        return "unknown";
    }

    private static AlgorithmFamily[] Families() => [.. Enum.GetValues<AlgorithmFamily>(), (AlgorithmFamily)99, (AlgorithmFamily)(-1)];

    private static AlgorithmRole[] Roles() => [.. Enum.GetValues<AlgorithmRole>(), (AlgorithmRole)99, (AlgorithmRole)(-1)];

    // Every role for the families whose primitive depends on the role, and for one family whose primitive does not. One role for the others.
    public static TheoryData<AlgorithmFamily, AlgorithmRole> FamiliesAndRoles()
    {
        var data = new TheoryData<AlgorithmFamily, AlgorithmRole>();
        foreach (var family in Families())
        {
            var everyRole = family == AlgorithmFamily.Aes || PrimitiveTable.Any(row => row.Family == family && row.Special.Length > 0);
            foreach (var role in Roles())
            {
                if (everyRole || role == AlgorithmRole.PublicKey)
                {
                    data.Add(family, role);
                }
            }
        }

        return data;
    }

    [Fact]
    public void The_table_of_the_test_covers_every_family_of_the_enum_so_that_a_new_family_fails_here_until_it_is_mapped()
    {
        var covered = PrimitiveTable.Select(row => row.Family).Order().ToArray();
        var all = Enum.GetValues<AlgorithmFamily>().Order().ToArray();

        Assert.Equal(all, covered);
    }

    [Theory]
    [MemberData(nameof(FamiliesAndRoles))]
    public async Task The_primitive_comes_from_the_family_and_for_two_families_from_the_role(AlgorithmFamily family, AlgorithmRole role)
    {
        var algorithm = Make("Test", family, QuantumSafety.Unknown);
        var asset = AssetOf("a1", CryptoAssetKind.Key, Use(algorithm, role));

        using var document = await WriteAsync(ReportOf(asset));

        var component = AlgorithmComponents(document).Single();
        Assert.Equal(ExpectedPrimitive(family, role), AlgorithmProperties(component).GetProperty("primitive").GetString());
    }

    [Fact]
    public async Task An_rsa_key_and_an_rsa_signature_scheme_are_a_pke_and_a_signature()
    {
        using var document = await WriteAsync(ReportOf(CertificateAsset("a1", Rsa2048, Sha256WithRsa)));

        var components = AlgorithmComponents(document);

        Assert.Equal(["pke", "signature"], components.Select(c => AlgorithmProperties(c).GetProperty("primitive").GetString()));
        Assert.Equal(["RSA-2048", "SHA256withRSA"], components.Select(c => c.GetProperty("name").GetString()));
    }

    [Fact]
    public async Task Three_certificates_with_the_same_key_algorithm_and_signature_algorithm_give_exactly_two_algorithm_components()
    {
        using var document = await WriteAsync(ReportOf(
            CertificateAsset("a1", Rsa2048, Sha256WithRsa),
            CertificateAsset("a2", AlgorithmCatalog.Rsa(2048), AlgorithmCatalog.FromSignatureOid("1.2.840.113549.1.1.11")),
            CertificateAsset("a3", Rsa2048, Sha256WithRsa)));

        Assert.Equal(2, AlgorithmComponents(document).Length);
        Assert.Equal(["algorithm-1", "algorithm-2"], AlgorithmComponents(document).Select(c => c.GetProperty("bom-ref").GetString()));
        Assert.Equal(["key-3", "algorithm-2"], DependsOn(document, "asset-3"));
    }

    [Fact]
    public async Task An_elliptic_curve_algorithm_used_once_as_a_key_and_once_for_key_exchange_gives_two_components()
    {
        var curve = Named("EC-P-256");
        var asset = AssetOf("a1", CryptoAssetKind.Protocol, Use(curve, AlgorithmRole.PublicKey), Use(curve, AlgorithmRole.KeyExchange));

        using var document = await WriteAsync(ReportOf(asset));

        var components = AlgorithmComponents(document);
        Assert.Equal(["signature", "key-agree"], components.Select(c => AlgorithmProperties(c).GetProperty("primitive").GetString()));
        Assert.Equal(["EC-P-256", "EC-P-256"], components.Select(c => c.GetProperty("name").GetString()));
        Assert.Equal(["algorithm-1", "algorithm-2"], DependsOn(document, "asset-1"));
    }

    [Fact]
    public async Task The_numbers_follow_the_first_use_during_the_walk_of_the_assets()
    {
        var first = AssetOf("a1", CryptoAssetKind.Key, Use(Named("AES-256"), AlgorithmRole.Encryption));
        var second = AssetOf("a2", CryptoAssetKind.Key, Use(Named("ML-KEM-768"), AlgorithmRole.KeyExchange), Use(Named("AES-256"), AlgorithmRole.Encryption), Use(Named("3DES"), AlgorithmRole.Encryption));

        using var document = await WriteAsync(ReportOf(first, second));

        Assert.Equal(
            ["AES-256", "ML-KEM-768", "3DES"],
            AlgorithmComponents(document).Select(c => c.GetProperty("name").GetString()));
        Assert.Equal(["algorithm-2", "algorithm-1", "algorithm-3"], DependsOn(document, "asset-2"));
    }

    [Fact]
    public async Task Two_algorithms_with_the_same_name_that_are_not_equal_by_value_are_two_components()
    {
        var sha256 = AlgorithmCatalog.FromSignatureOid("1.2.840.113549.1.1.10", "SHA-256");
        var sha384 = AlgorithmCatalog.FromSignatureOid("1.2.840.113549.1.1.10", "SHA-384");
        Assert.Equal(sha256.Name, sha384.Name);
        Assert.NotEqual(sha256, sha384);
        var asset = AssetOf("a1", CryptoAssetKind.Protocol, Use(sha256, AlgorithmRole.Signature), Use(sha384, AlgorithmRole.Signature), Use(sha256, AlgorithmRole.Signature));

        using var document = await WriteAsync(ReportOf(asset));

        var components = AlgorithmComponents(document);
        Assert.Equal(2, components.Length);
        Assert.Equal(["SHA-256", "SHA-384"], components.Select(c => Value(c, "qday:algorithm:hash")));
        Assert.Equal(["algorithm-1", "algorithm-2"], DependsOn(document, "asset-1"));
    }

    [Fact]
    public async Task Two_lookups_that_are_equal_by_value_are_one_component()
    {
        var byOid = AlgorithmCatalog.FromPublicKeyOid("1.2.840.113549.1.1.1", 2048);
        Assert.Equal(Rsa2048, byOid);
        Assert.NotSame(Rsa2048, byOid);
        var asset = AssetOf("a1", CryptoAssetKind.Protocol, Use(Rsa2048, AlgorithmRole.Signature), Use(byOid, AlgorithmRole.Signature));

        using var document = await WriteAsync(ReportOf(asset));

        Assert.Single(AlgorithmComponents(document));
    }

    [Fact]
    public async Task The_component_of_an_algorithm_has_its_properties_in_the_fixed_order()
    {
        var algorithm = Make("Test", AlgorithmFamily.Rsa, QuantumSafety.Vulnerable, keySizeBits: 3072, hashAlgorithm: "SHA-256", oid: "1.2.3");

        using var document = await WriteAsync(ReportOf(AssetOf("a1", CryptoAssetKind.Key, Use(algorithm, AlgorithmRole.Signature))));
        var component = AlgorithmComponents(document).Single();

        Assert.Equal(["type", "bom-ref", "name", "cryptoProperties", "properties"], Names(component));
        Assert.Equal(["assetType", "algorithmProperties", "oid"], Names(Crypto(component)));
        Assert.Equal("algorithm", Crypto(component).GetProperty("assetType").GetString());
        Assert.Equal("1.2.3", Crypto(component).GetProperty("oid").GetString());
        Assert.Equal(["primitive", "parameterSetIdentifier", "nistQuantumSecurityLevel"], Names(AlgorithmProperties(component)));
        Assert.Equal(
            ["qday:algorithm:family", "qday:algorithm:quantumSafety", "qday:algorithm:safetyReason", "qday:algorithm:hash", "qday:algorithm:keySizeBits"],
            PropertyNames(component));
        Assert.Equal("Rsa", Value(component, "qday:algorithm:family"));
        Assert.Equal("Vulnerable", Value(component, "qday:algorithm:quantumSafety"));
        Assert.Equal("reason", Value(component, "qday:algorithm:safetyReason"));
        Assert.Equal("SHA-256", Value(component, "qday:algorithm:hash"));
        Assert.Equal("3072", Value(component, "qday:algorithm:keySizeBits"));
    }

    [Fact]
    public async Task The_family_and_the_safety_outside_the_enum_are_written_as_numbers_of_the_invariant_culture()
    {
        var algorithm = Make("Test", (AlgorithmFamily)(-4), (QuantumSafety)(-8));

        using (Culture("ar-SA"))
        {
            using var document = await WriteAsync(ReportOf(AssetOf("a1", CryptoAssetKind.Key, Use(algorithm, AlgorithmRole.Signature))));
            var component = AlgorithmComponents(document).Single();

            Assert.Equal("-4", Value(component, "qday:algorithm:family"));
            Assert.Equal("-8", Value(component, "qday:algorithm:quantumSafety"));
            Assert.Equal("unknown", AlgorithmProperties(component).GetProperty("primitive").GetString());
        }
    }

    [Fact]
    public async Task The_name_of_an_algorithm_falls_back_to_its_oid_and_then_to_unnamed_and_the_key_component_has_the_same_name()
    {
        var byOid = Make(null, AlgorithmFamily.Rsa, QuantumSafety.Vulnerable, oid: "1.2.3");
        var nothing = Make(string.Empty, AlgorithmFamily.Rsa, QuantumSafety.Vulnerable, oid: string.Empty);
        var asset = AssetOf("a1", CryptoAssetKind.Certificate, Use(byOid, AlgorithmRole.PublicKey), Use(nothing, AlgorithmRole.Signature));

        using var document = await WriteAsync(ReportOf(asset));

        Assert.Equal("1.2.3", Component(document, "algorithm-1").GetProperty("name").GetString());
        Assert.Equal("(unnamed)", Component(document, "algorithm-2").GetProperty("name").GetString());
        Assert.Equal("1.2.3", Component(document, "key-1").GetProperty("name").GetString());
        Assert.False(Crypto(Component(document, "algorithm-2")).TryGetProperty("oid", out _));
    }

    [Fact]
    public async Task A_safety_reason_and_a_hash_that_are_null_are_left_out()
    {
        var algorithm = Make("Test", AlgorithmFamily.Aes);
        var withoutReason = Make("Test", AlgorithmFamily.Aes, QuantumSafety.Safe, safetyReason: null);

        using var document = await WriteAsync(ReportOf(AssetOf("a1", CryptoAssetKind.Key, Use(algorithm, AlgorithmRole.Encryption), Use(withoutReason, AlgorithmRole.Encryption))));
        var components = AlgorithmComponents(document);

        Assert.Equal(["qday:algorithm:family", "qday:algorithm:quantumSafety", "qday:algorithm:safetyReason"], PropertyNames(components[0]));
        Assert.Equal(["qday:algorithm:family", "qday:algorithm:quantumSafety"], PropertyNames(components[1]));
    }

    // name, the expected parameterSetIdentifier, the expected curve, the expected nistQuantumSecurityLevel (null: left out)
    public static TheoryData<string, string?, string?, int?> Parameters() => new()
    {
        { "RSA-2048", "2048", null, 0 },
        { "EC-P-256", null, "P-256", 0 },
        { "an unlisted curve", null, "x-unlisted-curve", 0 },
        { "Ed25519", null, null, 0 },
        { "X25519", null, null, 0 },
        { "ML-KEM-512", "512", null, 1 },
        { "ML-KEM-768", "768", null, 3 },
        { "ML-KEM-1024", "1024", null, 5 },
        { "ML-DSA-44", "44", null, 2 },
        { "ML-DSA-65", "65", null, 3 },
        { "ML-DSA-87", "87", null, 5 },
        { "SLH-DSA-SHA2-128s", "SHA2-128s", null, 1 },
        { "SLH-DSA-SHAKE-192f", "SHAKE-192f", null, 3 },
        { "SLH-DSA-SHA2-256s", "SHA2-256s", null, 5 },
        { "HSS-LMS", null, null, null },
        { "XMSS", null, null, null },
        { "AES-128", "128", null, 1 },
        { "AES-192", "192", null, 3 },
        { "AES-256", "256", null, 5 },
        { "3DES", "168", null, 0 },
        { "ChaCha20", "256", null, null },
        { "X25519MLKEM768", null, null, 3 },
        { "SecP384r1MLKEM1024", null, null, 5 },
        { "SHA256withRSA", null, null, 0 },
        { "RSASSA-PSS", null, null, 0 },
        { "an unknown OID", null, null, null },
    };

    private static CryptoAlgorithm FromCatalog(string name) => name switch
    {
        "RSA-2048" => Rsa2048,
        "EC-P-256" => AlgorithmCatalog.EllipticCurve("P-256"),
        "an unlisted curve" => AlgorithmCatalog.EllipticCurve("x-unlisted-curve"),
        "AES-128" => AlgorithmCatalog.Aes(128),
        "AES-192" => AlgorithmCatalog.Aes(192),
        "AES-256" => AlgorithmCatalog.Aes(256),
        "an unknown OID" => AlgorithmCatalog.FromSignatureOid("9.9.9.9"),
        _ => Named(name),
    };

    [Theory]
    [MemberData(nameof(Parameters))]
    public async Task The_parameter_set_the_curve_and_the_security_level_follow_the_algorithm(string name, string? parameterSet, string? curve, int? level)
    {
        var algorithm = FromCatalog(name);
        var asset = AssetOf("a1", CryptoAssetKind.Key, Use(algorithm, AlgorithmRole.PublicKey));

        using var document = await WriteAsync(ReportOf(asset));
        var properties = AlgorithmProperties(AlgorithmComponents(document).Single());

        Assert.Equal(parameterSet, properties.TryGetProperty("parameterSetIdentifier", out var s) ? s.GetString() : null);
        Assert.Equal(curve, properties.TryGetProperty("curve", out var c) ? c.GetString() : null);
        Assert.Equal(level, properties.TryGetProperty("nistQuantumSecurityLevel", out var q) ? q.GetInt32() : null);
    }

    [Fact]
    public async Task An_unknown_oid_is_named_by_its_oid_and_written_as_the_oid()
    {
        var algorithm = AlgorithmCatalog.FromSignatureOid("9.9.9.9");

        using var document = await WriteAsync(ReportOf(AssetOf("a1", CryptoAssetKind.Key, Use(algorithm, AlgorithmRole.Signature))));
        var component = AlgorithmComponents(document).Single();

        Assert.Equal("9.9.9.9", component.GetProperty("name").GetString());
        Assert.Equal("9.9.9.9", Crypto(component).GetProperty("oid").GetString());
        Assert.Equal("unknown", AlgorithmProperties(component).GetProperty("primitive").GetString());
        Assert.Equal("Unknown", Value(component, "qday:algorithm:quantumSafety"));
    }

    // family, name, safety, key size, parameter set, expected parameterSetIdentifier, expected curve, expected level
    public static TheoryData<AlgorithmFamily, string, QuantumSafety, int?, string?, string?, string?, int?> Constructed() => new()
    {
        // A vulnerable algorithm is level 0 before the rule of its family is looked at.
        { AlgorithmFamily.MlKem, "ML-KEM-768", QuantumSafety.Vulnerable, null, null, "768", null, 0 },
        { AlgorithmFamily.Aes, "AES-256", QuantumSafety.Vulnerable, 256, null, "256", null, 0 },
        { AlgorithmFamily.HybridKeyExchange, "X25519MLKEM768", QuantumSafety.Vulnerable, null, null, null, null, 0 },
        // Not vulnerable: the family rules.
        { AlgorithmFamily.MlKem, "ML-KEM-768", QuantumSafety.Safe, null, null, "768", null, 3 },
        { AlgorithmFamily.MlKem, "ML-KEM-1", QuantumSafety.Safe, null, null, "1", null, null },
        { AlgorithmFamily.MlKem, "ml-kem-768", QuantumSafety.Safe, null, null, null, null, null },
        { AlgorithmFamily.MlKem, "Custom", QuantumSafety.Safe, 5, null, "5", null, null },
        { AlgorithmFamily.MlKem, "Custom", QuantumSafety.Safe, null, null, null, null, null },
        { AlgorithmFamily.MlDsa, "ML-DSA-65", QuantumSafety.Safe, null, null, "65", null, 3 },
        { AlgorithmFamily.MlDsa, "ML-DSA-66", QuantumSafety.Safe, null, null, "66", null, null },
        { AlgorithmFamily.MlDsa, "Custom", QuantumSafety.Safe, 7, null, "7", null, null },
        { AlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-128s", QuantumSafety.Safe, null, null, "SHA2-128s", null, 1 },
        { AlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-192s", QuantumSafety.Safe, null, null, "SHA2-192s", null, 3 },
        { AlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-256s", QuantumSafety.Safe, null, null, "SHA2-256s", null, 5 },
        { AlgorithmFamily.SlhDsa, "SLH-DSA-X", QuantumSafety.Safe, null, null, "X", null, null },
        { AlgorithmFamily.SlhDsa, "Custom-128", QuantumSafety.Safe, null, null, null, null, 1 },
        { AlgorithmFamily.Aes, "AES-128", QuantumSafety.Weakened, 128, null, "128", null, 1 },
        { AlgorithmFamily.Aes, "AES-192", QuantumSafety.Safe, 192, null, "192", null, 3 },
        { AlgorithmFamily.Aes, "AES-256", QuantumSafety.Safe, 256, null, "256", null, 5 },
        { AlgorithmFamily.Aes, "AES-100", QuantumSafety.Safe, 100, null, "100", null, null },
        { AlgorithmFamily.Aes, "AES", QuantumSafety.Safe, null, null, null, null, null },
        { AlgorithmFamily.TripleDes, "3DES", QuantumSafety.Weakened, 168, null, "168", null, 0 },
        { AlgorithmFamily.HybridKeyExchange, "X25519MLKEM768", QuantumSafety.Transitional, null, null, null, null, 3 },
        { AlgorithmFamily.HybridKeyExchange, "X25519MLKEM1024", QuantumSafety.Transitional, null, null, null, null, 5 },
        { AlgorithmFamily.HybridKeyExchange, "MLKEM768-first", QuantumSafety.Transitional, null, null, null, null, null },
        { AlgorithmFamily.HybridKeyExchange, "X25519mlkem768", QuantumSafety.Transitional, null, null, null, null, null },
        { AlgorithmFamily.CompositeSignature, "MLDSA65-ECDSA-P256", QuantumSafety.Transitional, null, null, null, null, null },
        // A curve is written for an elliptic-curve algorithm only, and its key size is not a parameter set.
        { AlgorithmFamily.EllipticCurve, "EC-P-256", QuantumSafety.Vulnerable, 256, "P-256", null, "P-256", 0 },
        { AlgorithmFamily.EllipticCurve, "EC-none", QuantumSafety.Vulnerable, 256, null, null, null, 0 },
        { AlgorithmFamily.EllipticCurve, "EC-none", QuantumSafety.Vulnerable, null, string.Empty, null, null, 0 },
        { AlgorithmFamily.Rsa, "RSA-2048", QuantumSafety.Vulnerable, 2048, "P-256", "2048", null, 0 },
        { AlgorithmFamily.EdDsa, "Ed25519", QuantumSafety.Vulnerable, null, "Ed25519", null, null, 0 },
        { AlgorithmFamily.Unknown, "Mystery", QuantumSafety.Unknown, 77, "Curve", "77", null, null },
        { (AlgorithmFamily)99, "Outside", QuantumSafety.Safe, 12, null, "12", null, null },
    };

    [Theory]
    [MemberData(nameof(Constructed))]
    public async Task The_rules_hold_for_algorithms_that_the_catalog_does_not_give(
        AlgorithmFamily family,
        string name,
        QuantumSafety safety,
        int? keySize,
        string? parameterSet,
        string? expectedParameterSet,
        string? expectedCurve,
        int? expectedLevel)
    {
        var algorithm = Make(name, family, safety, keySize, parameterSet);

        using var document = await WriteAsync(ReportOf(AssetOf("a1", CryptoAssetKind.Key, Use(algorithm, AlgorithmRole.PublicKey))));
        var properties = AlgorithmProperties(AlgorithmComponents(document).Single());

        Assert.Equal(expectedParameterSet, properties.TryGetProperty("parameterSetIdentifier", out var s) ? s.GetString() : null);
        Assert.Equal(expectedCurve, properties.TryGetProperty("curve", out var c) ? c.GetString() : null);
        Assert.Equal(expectedLevel, properties.TryGetProperty("nistQuantumSecurityLevel", out var q) ? q.GetInt32() : null);
    }

    [Fact]
    public async Task The_key_size_of_an_algorithm_is_written_with_the_invariant_culture()
    {
        var algorithm = Make("Test", AlgorithmFamily.Rsa, QuantumSafety.Vulnerable, keySizeBits: 1234567);

        using (Culture("ar-SA"))
        {
            using var document = await WriteAsync(ReportOf(AssetOf("a1", CryptoAssetKind.Key, Use(algorithm, AlgorithmRole.PublicKey))));
            var component = AlgorithmComponents(document).Single();

            Assert.Equal("1234567", Value(component, "qday:algorithm:keySizeBits"));
            Assert.Equal("1234567", AlgorithmProperties(component).GetProperty("parameterSetIdentifier").GetString());
            Assert.Equal(1234567, Crypto(Component(document, "asset-1")).GetProperty("relatedCryptoMaterialProperties").GetProperty("size").GetInt32());
        }
    }
}

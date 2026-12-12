// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using QDay.Core.Algorithms;
using QDay.Core.Model;

using static QDay.Reporting.Tests.CsvTestSupport;
using static QDay.Reporting.Tests.CycloneDxTestSupport;

namespace QDay.Reporting.Tests;

/// <summary>The asset components and their key components, the hashes, the kinds, the properties and the dependencies.</summary>
public class CycloneDxComponentTests
{
    private static readonly CryptoAlgorithm Rsa2048 = AlgorithmCatalog.Rsa(2048);
    private static readonly CryptoAlgorithm Sha256WithRsa = AlgorithmCatalog.FromSignatureOid("1.2.840.113549.1.1.11");

    [Fact]
    public async Task A_certificate_has_every_property_of_the_design()
    {
        using var document = await WriteAsync(CycloneDxFixedDocument.Report());
        var component = Component(document, "asset-1");

        Assert.Equal(["type", "bom-ref", "name", "hashes", "evidence", "cryptoProperties", "properties"], Names(component));
        Assert.Equal("cryptographic-asset", component.GetProperty("type").GetString());
        Assert.Equal("web-cert", component.GetProperty("name").GetString());
        Assert.Equal(
            [("SHA-256", new string('A', 64)), ("SHA-1", new string('b', 40))],
            component.GetProperty("hashes").EnumerateArray().Select(h => (h.GetProperty("alg").GetString()!, h.GetProperty("content").GetString()!)));
        Assert.Equal(
            "/subscriptions/1/vaults/kv/certificates/web-cert",
            component.GetProperty("evidence").GetProperty("occurrences")[0].GetProperty("location").GetString());

        var crypto = Crypto(component);
        Assert.Equal(["assetType", "certificateProperties"], Names(crypto));
        Assert.Equal("certificate", crypto.GetProperty("assetType").GetString());
        var certificate = crypto.GetProperty("certificateProperties");
        Assert.Equal(
            ["subjectName", "issuerName", "notValidBefore", "notValidAfter", "signatureAlgorithmRef", "subjectPublicKeyRef", "certificateFormat"],
            Names(certificate));
        Assert.Equal("CN=web.example.test", certificate.GetProperty("subjectName").GetString());
        Assert.Equal("CN=Example Issuing CA", certificate.GetProperty("issuerName").GetString());
        Assert.Equal("2026-03-04T00:00:00Z", certificate.GetProperty("notValidBefore").GetString());
        Assert.Equal("2031-03-04T00:00:00Z", certificate.GetProperty("notValidAfter").GetString());
        Assert.Equal("algorithm-2", certificate.GetProperty("signatureAlgorithmRef").GetString());
        Assert.Equal("key-1", certificate.GetProperty("subjectPublicKeyRef").GetString());
        Assert.Equal("X.509", certificate.GetProperty("certificateFormat").GetString());

        Assert.Equal(
            [
                "qday:asset:id", "qday:asset:kind", "qday:asset:remediability", "qday:asset:priority", "qday:asset:score",
                "qday:milestone:earliest", "qday:milestone:earliestDate", "qday:milestone", "qday:milestone", "qday:milestone",
                "qday:location:provider", "qday:location:resourceType", "qday:location:resourceId", "qday:location:parentResourceId",
                "qday:location:accountId", "qday:location:scopeId", "qday:location:region",
                "qday:certificate:serialNumber", "qday:certificate:isCertificateAuthority", "qday:certificate:pathLengthConstraint",
                "qday:certificate:isSelfIssued", "qday:certificate:subjectAlternativeName", "qday:certificate:subjectAlternativeName",
                "qday:certificate:keyUsage", "qday:certificate:extendedKeyUsage", "qday:certificate:extendedKeyUsage",
                "qday:asset:property:enabled", "qday:asset:property:vault",
            ],
            PropertyNames(component));
        Assert.Equal("a1", Value(component, "qday:asset:id"));
        Assert.Equal("Certificate", Value(component, "qday:asset:kind"));
        Assert.Equal("CustomerControlled", Value(component, "qday:asset:remediability"));
        Assert.Equal("High", Value(component, "qday:asset:priority"));
        Assert.Equal("65", Value(component, "qday:asset:score"));
        Assert.Equal("azure", Value(component, "qday:location:provider"));
        Assert.Equal("Microsoft.KeyVault/vaults/certificates", Value(component, "qday:location:resourceType"));
        Assert.Equal("/subscriptions/1/vaults/kv/certificates/web-cert", Value(component, "qday:location:resourceId"));
        Assert.Equal("/subscriptions/1/vaults/kv", Value(component, "qday:location:parentResourceId"));
        Assert.Equal("tenant-1", Value(component, "qday:location:accountId"));
        Assert.Equal("/subscriptions/1", Value(component, "qday:location:scopeId"));
        Assert.Equal("westus", Value(component, "qday:location:region"));
        Assert.Equal("0A1B2C", Value(component, "qday:certificate:serialNumber"));
        Assert.Equal("false", Value(component, "qday:certificate:isCertificateAuthority"));
        Assert.Equal("0", Value(component, "qday:certificate:pathLengthConstraint"));
        Assert.Equal("false", Value(component, "qday:certificate:isSelfIssued"));
        Assert.Equal(["DNS:web.example.test", "DNS:www.example.test"], Values(component, "qday:certificate:subjectAlternativeName"));
        Assert.Equal(["digitalSignature"], Values(component, "qday:certificate:keyUsage"));
        Assert.Equal(["serverAuth", "clientAuth"], Values(component, "qday:certificate:extendedKeyUsage"));
        Assert.Equal("kv", Value(component, "qday:asset:property:vault"));
        Assert.Equal("true", Value(component, "qday:asset:property:enabled"));
    }

    [Fact]
    public async Task A_certificate_has_a_public_key_component_and_the_algorithm_components_it_points_at()
    {
        using var document = await WriteAsync(ReportOf(CertificateAsset("a1", Rsa2048, Sha256WithRsa)));

        Assert.Equal(["asset-1", "key-1", "algorithm-1", "algorithm-2"], References(document));
        var key = Component(document, "key-1");
        Assert.Equal(["type", "bom-ref", "name", "cryptoProperties"], Names(key));
        Assert.Equal("RSA-2048", key.GetProperty("name").GetString());
        Assert.Equal("related-crypto-material", Crypto(key).GetProperty("assetType").GetString());
        var material = Crypto(key).GetProperty("relatedCryptoMaterialProperties");
        Assert.Equal(["type", "algorithmRef", "size"], Names(material));
        Assert.Equal("public-key", material.GetProperty("type").GetString());
        Assert.Equal("algorithm-1", material.GetProperty("algorithmRef").GetString());
        Assert.Equal(2048, material.GetProperty("size").GetInt32());
        Assert.False(key.TryGetProperty("properties", out _));
        Assert.Equal(["key-1", "algorithm-2"], DependsOn(document, "asset-1"));
        Assert.Equal(["algorithm-1"], DependsOn(document, "key-1"));
        Assert.Empty(DependsOn(document, "algorithm-1"));
        Assert.Empty(DependsOn(document, "algorithm-2"));
    }

    [Fact]
    public async Task The_key_component_has_no_size_when_the_key_size_is_not_known()
    {
        var unsized = Named("ML-DSA-65");
        Assert.Null(unsized.KeySizeBits);

        using var document = await WriteAsync(ReportOf(CertificateAsset("a1", unsized, Sha256WithRsa)));

        var material = Crypto(Component(document, "key-1")).GetProperty("relatedCryptoMaterialProperties");
        Assert.Equal(["type", "algorithmRef"], Names(material));
    }

    [Fact]
    public async Task A_certificate_without_certificate_details_has_no_hashes_and_no_certificate_properties()
    {
        var asset = CertificateAsset("a1", Rsa2048, Sha256WithRsa) with { Certificate = null };

        using var document = await WriteAsync(ReportOf(asset));
        var component = Component(document, "asset-1");

        Assert.False(component.TryGetProperty("hashes", out _));
        var certificate = Crypto(component).GetProperty("certificateProperties");
        Assert.Equal(["signatureAlgorithmRef", "subjectPublicKeyRef", "certificateFormat"], Names(certificate));
        Assert.DoesNotContain(PropertyNames(component), name => name.StartsWith("qday:certificate:", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_certificate_without_a_use_of_the_role_public_key_has_no_key_component_and_no_subject_public_key_reference()
    {
        var asset = AssetOf("a1", CryptoAssetKind.Certificate, Use(Sha256WithRsa, AlgorithmRole.Signature));

        using var document = await WriteAsync(ReportOf(asset));

        Assert.Equal(["asset-1", "algorithm-1"], References(document));
        var certificate = Crypto(Component(document, "asset-1")).GetProperty("certificateProperties");
        Assert.False(certificate.TryGetProperty("subjectPublicKeyRef", out _));
        Assert.Equal("algorithm-1", certificate.GetProperty("signatureAlgorithmRef").GetString());
        Assert.Equal(["algorithm-1"], DependsOn(document, "asset-1"));
    }

    [Fact]
    public async Task A_certificate_without_a_use_of_the_role_signature_has_no_signature_algorithm_reference()
    {
        var asset = AssetOf("a1", CryptoAssetKind.Certificate, Use(Rsa2048, AlgorithmRole.PublicKey));

        using var document = await WriteAsync(ReportOf(asset));

        var certificate = Crypto(Component(document, "asset-1")).GetProperty("certificateProperties");
        Assert.False(certificate.TryGetProperty("signatureAlgorithmRef", out _));
        Assert.Equal("key-1", certificate.GetProperty("subjectPublicKeyRef").GetString());
        Assert.Equal(["key-1"], DependsOn(document, "asset-1"));
    }

    [Fact]
    public async Task A_certificate_without_any_use_has_neither_reference_and_no_dependencies()
    {
        using var document = await WriteAsync(ReportOf(AssetOf("a1", CryptoAssetKind.Certificate)));

        var certificate = Crypto(Component(document, "asset-1")).GetProperty("certificateProperties");
        Assert.Equal(["subjectName", "issuerName", "notValidBefore", "notValidAfter", "certificateFormat"], Names(certificate));
        Assert.Empty(DependsOn(document, "asset-1"));
        Assert.Equal(["asset-1"], References(document));
    }

    [Fact]
    public async Task Only_the_first_use_of_the_role_public_key_becomes_the_key_and_the_first_signature_is_the_signature_algorithm()
    {
        var other = Named("EC-P-256");
        var asset = AssetOf(
            "a1",
            CryptoAssetKind.Certificate,
            Use(Rsa2048, AlgorithmRole.Signature),
            Use(Rsa2048, AlgorithmRole.PublicKey),
            Use(other, AlgorithmRole.PublicKey),
            Use(Sha256WithRsa, AlgorithmRole.Signature));

        using var document = await WriteAsync(ReportOf(asset));

        // Components in the order of first use: RSA-2048 as a signature (1), RSA-2048 as a public key (2), the curve as a public key
        // (3), SHA256withRSA (4). The second use is the key; the third stays in the dependencies.
        var certificate = Crypto(Component(document, "asset-1")).GetProperty("certificateProperties");
        Assert.Equal("algorithm-1", certificate.GetProperty("signatureAlgorithmRef").GetString());
        Assert.Equal("algorithm-2", Crypto(Component(document, "key-1")).GetProperty("relatedCryptoMaterialProperties").GetProperty("algorithmRef").GetString());
        Assert.Equal(["key-1", "algorithm-1", "algorithm-3", "algorithm-4"], DependsOn(document, "asset-1"));
    }

    [Fact]
    public async Task A_use_that_needs_the_same_algorithm_component_as_the_key_is_listed_in_the_dependencies()
    {
        var asset = AssetOf("a1", CryptoAssetKind.Certificate, Use(Rsa2048, AlgorithmRole.PublicKey), Use(Rsa2048, AlgorithmRole.PublicKey));

        using var document = await WriteAsync(ReportOf(asset));

        Assert.Equal(["asset-1", "key-1", "algorithm-1"], References(document));
        Assert.Equal(["key-1", "algorithm-1"], DependsOn(document, "asset-1"));
        Assert.Equal(["algorithm-1"], DependsOn(document, "key-1"));
    }

    [Fact]
    public async Task The_dependencies_of_an_asset_never_repeat_a_reference()
    {
        var asset = AssetOf(
            "a1",
            CryptoAssetKind.Certificate,
            Use(Rsa2048, AlgorithmRole.PublicKey),
            Use(Sha256WithRsa, AlgorithmRole.Signature),
            Use(Sha256WithRsa, AlgorithmRole.Signature),
            Use(Sha256WithRsa, AlgorithmRole.Signature));

        using var document = await WriteAsync(ReportOf(asset));

        Assert.Equal(["key-1", "algorithm-2"], DependsOn(document, "asset-1"));
    }

    [Fact]
    public async Task Every_component_has_one_dependency_entry_in_the_order_of_the_components()
    {
        using var document = await WriteAsync(ReportOf(
            CertificateAsset("a1", Rsa2048, Sha256WithRsa),
            AssetOf("a2", CryptoAssetKind.Key, Use(Named("AES-256"), AlgorithmRole.Encryption)),
            CertificateAsset("a3", Rsa2048, Sha256WithRsa)));

        Assert.Equal(
            ["asset-1", "key-1", "asset-2", "asset-3", "key-3", "algorithm-1", "algorithm-2", "algorithm-3"],
            References(document));
        Assert.Equal(References(document), Dependencies(document).EnumerateArray().Select(d => d.GetProperty("ref").GetString()!));
        Assert.Equal(["key-3", "algorithm-2"], DependsOn(document, "asset-3"));
    }

    public static TheoryData<string, string?, string?, bool, bool, bool, bool> Thumbprints() => new()
    {
        { "both fit", "0123456789abcdef0123456789ABCDEF0123456789abcdef0123456789ABCDEF", "0123456789abcdef0123456789ABCDEF01234567", true, true, false, false },
        { "lower case is accepted", new string('f', 64), new string('e', 40), true, true, false, false },
        { "63 digits", new string('a', 63), new string('b', 40), false, true, true, false },
        { "65 digits", new string('a', 65), new string('b', 40), false, true, true, false },
        { "a G in 64 characters", new string('a', 63) + "G", new string('b', 40), false, true, true, false },
        { "empty", "", new string('b', 40), false, true, true, false },
        { "null", null, new string('b', 40), false, true, false, false },
        { "sha1 of 39 digits", new string('a', 64), new string('b', 39), true, false, false, true },
        { "sha1 with a space", new string('a', 64), new string('b', 39) + " ", true, false, false, true },
        { "sha1 empty", new string('a', 64), "", true, false, false, true },
        { "sha1 null", new string('a', 64), null, true, false, false, false },
        { "a sha1 of 64 digits", new string('a', 64), new string('a', 64), true, false, false, true },
        { "a sha256 of 40 digits", new string('a', 40), new string('b', 40), false, true, true, false },
        { "a thumbprint that ends with a line feed", new string('a', 63) + "\n", new string('b', 40), false, true, true, false },
        { "no digit but a full-width one", new string('a', 63) + "\uFF11", new string('b', 40), false, true, true, false },
        { "neither fits", "AABB", "CC", false, false, true, true },
        { "neither is there", null, null, false, false, false, false },
    };

    [Theory]
    [MemberData(nameof(Thumbprints))]
    public async Task Only_a_thumbprint_of_exactly_64_or_40_hex_digits_is_a_hash_and_the_others_that_are_not_null_become_properties(
        string description,
        string? sha256,
        string? sha1,
        bool sha256IsHash,
        bool sha1IsHash,
        bool sha256IsProperty,
        bool sha1IsProperty)
    {
        var certificate = FittingCertificate() with { Sha256Thumbprint = sha256!, Sha1Thumbprint = sha1! };
        var asset = CertificateAsset("a1", Rsa2048, Sha256WithRsa) with { Certificate = certificate };

        using var document = await WriteAsync(ReportOf(asset));
        var component = Component(document, "asset-1");

        var hashes = component.TryGetProperty("hashes", out var list)
            ? list.EnumerateArray().Select(h => (h.GetProperty("alg").GetString()!, h.GetProperty("content").GetString()!)).ToArray()
            : [];
        var expectedHashes = new List<(string, string)>();
        if (sha256IsHash)
        {
            expectedHashes.Add(("SHA-256", sha256!));
        }

        if (sha1IsHash)
        {
            expectedHashes.Add(("SHA-1", sha1!));
        }

        Assert.True(expectedHashes.SequenceEqual(hashes), description + ": hashes");
        Assert.Equal(expectedHashes.Count > 0, component.TryGetProperty("hashes", out _));
        Assert.True(sha256IsProperty == (Values(component, "qday:certificate:sha256Thumbprint").Length == 1), description + ": sha256 property");
        Assert.True(sha1IsProperty == (Values(component, "qday:certificate:sha1Thumbprint").Length == 1), description + ": sha1 property");
        if (sha256IsProperty)
        {
            Assert.Equal(sha256, Value(component, "qday:certificate:sha256Thumbprint"));
        }

        if (sha1IsProperty)
        {
            Assert.Equal(sha1, Value(component, "qday:certificate:sha1Thumbprint"));
        }
    }

    [Fact]
    public async Task The_thumbprint_properties_come_after_the_usages_and_before_the_properties_of_the_dictionary()
    {
        var certificate = FittingCertificate() with
        {
            Sha256Thumbprint = "AABB",
            Sha1Thumbprint = "CC",
            KeyUsages = ["digitalSignature"],
        };
        var asset = CertificateAsset("a1", Rsa2048, Sha256WithRsa) with
        {
            Certificate = certificate,
            Properties = new Dictionary<string, string> { ["k"] = "v" },
        };

        using var document = await WriteAsync(ReportOf(asset));
        var names = PropertyNames(Component(document, "asset-1"));

        Assert.Equal(
            ["qday:certificate:keyUsage", "qday:certificate:sha256Thumbprint", "qday:certificate:sha1Thumbprint", "qday:asset:property:k"],
            names[^4..]);
    }

    [Fact]
    public async Task A_certificate_authority_with_a_path_length_and_a_self_issued_one_say_so()
    {
        var certificate = FittingCertificate() with { IsCertificateAuthority = true, PathLengthConstraint = 3, IsSelfIssued = true };
        var asset = CertificateAsset("a1", Rsa2048, Sha256WithRsa) with { Certificate = certificate };

        using var document = await WriteAsync(ReportOf(asset));
        var component = Component(document, "asset-1");

        Assert.Equal("true", Value(component, "qday:certificate:isCertificateAuthority"));
        Assert.Equal("3", Value(component, "qday:certificate:pathLengthConstraint"));
        Assert.Equal("true", Value(component, "qday:certificate:isSelfIssued"));
    }

    [Fact]
    public async Task A_path_length_that_is_not_there_is_left_out_and_a_negative_one_is_written_with_the_invariant_culture()
    {
        var asset = CertificateAsset("a1", Rsa2048, Sha256WithRsa);

        using var document = await WriteAsync(ReportOf(asset));
        Assert.Empty(Values(Component(document, "asset-1"), "qday:certificate:pathLengthConstraint"));

        var negative = asset with { Certificate = FittingCertificate() with { PathLengthConstraint = -2 } };
        using (Culture("ar-SA"))
        {
            using var second = await WriteAsync(ReportOf(negative));
            Assert.Equal("-2", Value(Component(second, "asset-1"), "qday:certificate:pathLengthConstraint"));
        }
    }

    [Fact]
    public async Task The_evidence_is_left_out_when_the_resource_id_is_null_or_empty_and_the_location_properties_follow_their_values()
    {
        var asset = CertificateAsset("a1", Rsa2048, Sha256WithRsa) with
        {
            Location = new AssetLocation { ProviderId = "p", ResourceId = null!, ResourceType = "t" },
        };

        using var document = await WriteAsync(ReportOf(asset));
        var component = Component(document, "asset-1");

        Assert.False(component.TryGetProperty("evidence", out _));
        Assert.Equal(["p"], Values(component, "qday:location:provider"));
        Assert.Empty(Values(component, "qday:location:resourceId"));
        Assert.Empty(Values(component, "qday:location:parentResourceId"));
        Assert.Empty(Values(component, "qday:location:region"));
    }

    [Fact]
    public async Task The_name_of_an_asset_falls_back_to_its_id_and_then_to_unnamed()
    {
        var named = AssetOf("a1", CryptoAssetKind.Key, Use(Rsa2048, AlgorithmRole.PublicKey)) with { Name = "the name" };
        var unnamed = AssetOf("a2", CryptoAssetKind.Key) with { Name = string.Empty };
        var nullName = AssetOf("a3", CryptoAssetKind.Key) with { Name = null! };
        var nothing = AssetOf("a4", CryptoAssetKind.Key) with { Name = string.Empty, Id = null! };

        using var document = await WriteAsync(ReportOf(named, unnamed, nullName, nothing));
        var names = Components(document).EnumerateArray().Where(c => c.GetProperty("bom-ref").GetString()!.StartsWith("asset-", StringComparison.Ordinal))
            .Select(c => c.GetProperty("name").GetString()).ToArray();

        Assert.Equal(["the name", "a2", "a3", "(unnamed)"], names);
        Assert.Empty(Values(Component(document, "asset-4"), "qday:asset:id"));
    }

    [Fact]
    public async Task A_key_has_the_reference_and_the_key_size_of_its_first_use()
    {
        var asset = AssetOf("a1", CryptoAssetKind.Key, Use(Named("AES-256"), AlgorithmRole.Encryption), Use(Rsa2048, AlgorithmRole.PublicKey));

        using var document = await WriteAsync(ReportOf(asset));
        var crypto = Crypto(Component(document, "asset-1"));

        Assert.Equal(["assetType", "relatedCryptoMaterialProperties"], Names(crypto));
        Assert.Equal("related-crypto-material", crypto.GetProperty("assetType").GetString());
        var material = crypto.GetProperty("relatedCryptoMaterialProperties");
        Assert.Equal(["type", "algorithmRef", "size"], Names(material));
        Assert.Equal("key", material.GetProperty("type").GetString());
        Assert.Equal("algorithm-1", material.GetProperty("algorithmRef").GetString());
        Assert.Equal(256, material.GetProperty("size").GetInt32());
        Assert.Equal(["algorithm-1", "algorithm-2"], DependsOn(document, "asset-1"));
        Assert.Equal(["asset-1", "algorithm-1", "algorithm-2"], References(document));
    }

    [Fact]
    public async Task A_key_without_a_use_has_neither_reference_nor_size_and_a_key_of_an_unknown_size_has_no_size()
    {
        var empty = AssetOf("a1", CryptoAssetKind.Key);
        var unsized = AssetOf("a2", CryptoAssetKind.Key, Use(Named("ML-KEM-768"), AlgorithmRole.KeyExchange));

        using var document = await WriteAsync(ReportOf(empty, unsized));

        var first = Crypto(Component(document, "asset-1")).GetProperty("relatedCryptoMaterialProperties");
        Assert.Equal(["type"], Names(first));
        var second = Crypto(Component(document, "asset-2")).GetProperty("relatedCryptoMaterialProperties");
        Assert.Equal(["type", "algorithmRef"], Names(second));
    }

    [Fact]
    public async Task A_protocol_lists_the_algorithm_components_of_all_its_uses_each_once_in_order()
    {
        var asset = AssetOf(
            "a1",
            CryptoAssetKind.Protocol,
            Use(Named("X25519MLKEM768"), AlgorithmRole.KeyExchange),
            Use(Named("AES-256"), AlgorithmRole.Encryption),
            Use(Named("X25519MLKEM768"), AlgorithmRole.KeyExchange),
            Use(Rsa2048, AlgorithmRole.Signature));

        using var document = await WriteAsync(ReportOf(asset));
        var crypto = Crypto(Component(document, "asset-1"));

        Assert.Equal(["assetType", "protocolProperties"], Names(crypto));
        Assert.Equal("protocol", crypto.GetProperty("assetType").GetString());
        var protocol = crypto.GetProperty("protocolProperties");
        Assert.Equal(["type", "cryptoRefArray"], Names(protocol));
        Assert.Equal("unknown", protocol.GetProperty("type").GetString());
        Assert.Equal(["algorithm-1", "algorithm-2", "algorithm-3"], protocol.GetProperty("cryptoRefArray").EnumerateArray().Select(e => e.GetString()!));
        Assert.Equal(["algorithm-1", "algorithm-2", "algorithm-3"], DependsOn(document, "asset-1"));
    }

    [Fact]
    public async Task A_protocol_without_a_use_has_no_array_of_references()
    {
        using var document = await WriteAsync(ReportOf(AssetOf("a1", CryptoAssetKind.Protocol)));

        var protocol = Crypto(Component(document, "asset-1")).GetProperty("protocolProperties");

        Assert.Equal(["type"], Names(protocol));
    }

    [Theory]
    [InlineData(CryptoAssetKind.Unknown, "Unknown")]
    [InlineData((CryptoAssetKind)99, "99")]
    [InlineData((CryptoAssetKind)(-3), "-3")]
    public async Task Any_other_kind_is_a_related_crypto_material_of_the_type_unknown(CryptoAssetKind kind, string kindText)
    {
        var asset = AssetOf("a1", CryptoAssetKind.Key, Use(Rsa2048, AlgorithmRole.PublicKey)) with { Kind = kind, Certificate = FittingCertificate() };

        using (Culture("ar-SA"))
        {
            using var document = await WriteAsync(ReportOf(asset));
            var component = Component(document, "asset-1");

            Assert.Equal("related-crypto-material", Crypto(component).GetProperty("assetType").GetString());
            var material = Crypto(component).GetProperty("relatedCryptoMaterialProperties");
            Assert.Equal("unknown", material.GetProperty("type").GetString());
            Assert.Equal("algorithm-1", material.GetProperty("algorithmRef").GetString());
            Assert.Equal(2048, material.GetProperty("size").GetInt32());
            Assert.Equal(kindText, Value(component, "qday:asset:kind"));
            Assert.Equal(["asset-1", "algorithm-1"], References(document));

            // An asset of another kind that holds certificate details still has hashes and certificate properties.
            Assert.True(component.TryGetProperty("hashes", out _));
            Assert.Equal("true", Value(component, "qday:certificate:isCertificateAuthority"));
        }
    }

    [Fact]
    public async Task The_remediability_and_the_kind_are_written_with_their_names()
    {
        var asset = AssetOf("a1", CryptoAssetKind.Key) with { Remediability = Remediability.ProviderControlled };

        using var document = await WriteAsync(ReportOf(asset));
        var component = Component(document, "asset-1");

        Assert.Equal("ProviderControlled", Value(component, "qday:asset:remediability"));
        Assert.Equal("Key", Value(component, "qday:asset:kind"));
    }

    [Fact]
    public async Task The_priority_and_the_score_of_an_asset_come_from_the_finding_with_the_highest_score()
    {
        var asset = CertificateAsset("a1", Rsa2048, Sha256WithRsa);
        var findings = new[]
        {
            Finding("a1", "QDAY1001", 40) with { Priority = FindingPriority.Medium },
            Finding("other", "QDAY1001", 99) with { Priority = FindingPriority.Critical },
            Finding("a1", "QDAY1002", 90) with { Priority = FindingPriority.High },
            Finding("a1", "QDAY1003", 10) with { Priority = FindingPriority.Low },
        };

        using var document = await WriteAsync(Report(Result([asset], findings)));
        var component = Component(document, "asset-1");

        Assert.Equal("High", Value(component, "qday:asset:priority"));
        Assert.Equal("90", Value(component, "qday:asset:score"));
    }

    [Fact]
    public async Task When_two_findings_share_the_highest_score_the_first_one_in_the_order_of_the_findings_wins()
    {
        var asset = CertificateAsset("a1", Rsa2048, Sha256WithRsa);
        var findings = new[]
        {
            Finding("a1", "QDAY1001", 70) with { Priority = FindingPriority.High },
            Finding("a1", "QDAY1002", 70) with { Priority = FindingPriority.Critical },
        };

        using var document = await WriteAsync(Report(Result([asset], findings)));

        Assert.Equal("High", Value(Component(document, "asset-1"), "qday:asset:priority"));
    }

    [Fact]
    public async Task An_asset_with_no_finding_has_no_priority_and_no_score_and_a_negative_score_is_written_as_it_is()
    {
        var asset = CertificateAsset("a1", Rsa2048, Sha256WithRsa);
        var negative = CertificateAsset("a2", Rsa2048, Sha256WithRsa);
        var findings = new[] { Finding("a2", "QDAY1001", -5) with { Priority = (FindingPriority)(-1) } };

        using (Culture("ar-SA"))
        {
            using var document = await WriteAsync(Report(Result([asset, negative], findings)));

            Assert.Empty(Values(Component(document, "asset-1"), "qday:asset:priority"));
            Assert.Empty(Values(Component(document, "asset-1"), "qday:asset:score"));
            Assert.Equal("-1", Value(Component(document, "asset-2"), "qday:asset:priority"));
            Assert.Equal("-5", Value(Component(document, "asset-2"), "qday:asset:score"));
        }
    }

    [Fact]
    public async Task A_null_id_matches_no_finding_not_even_one_with_a_null_asset_id()
    {
        var asset = CertificateAsset("a1", Rsa2048, Sha256WithRsa) with { Id = null! };
        var finding = Finding("a1") with { AssetId = null! };

        using var document = await WriteAsync(Report(Result([asset], [finding])));
        var component = Component(document, "asset-1");

        Assert.Empty(Values(component, "qday:asset:id"));
        Assert.Empty(Values(component, "qday:asset:priority"));
        Assert.Empty(Values(component, "qday:asset:score"));
    }

    [Fact]
    public async Task The_asset_id_of_a_finding_is_compared_ordinally()
    {
        var asset = CertificateAsset("ID", Rsa2048, Sha256WithRsa);
        var finding = Finding("id");

        using var document = await WriteAsync(Report(Result([asset], [finding])));

        Assert.Empty(Values(Component(document, "asset-1"), "qday:asset:score"));
    }

    [Fact]
    public async Task The_properties_of_the_dictionary_are_written_in_ordinal_order_of_the_key_and_not_in_insertion_order()
    {
        var properties = new Dictionary<string, string>
        {
            ["b"] = "2",
            ["a"] = "1",
            ["B"] = "3",
            ["\u00E9"] = "4",
            ["Z"] = "5",
            [""] = "6",
        };
        var asset = AssetOf("a1", CryptoAssetKind.Key) with { Properties = properties };

        using var document = await WriteAsync(ReportOf(asset));
        var entries = Component(document, "asset-1").GetProperty("properties").EnumerateArray()
            .Where(p => p.GetProperty("name").GetString()!.StartsWith("qday:asset:property:", StringComparison.Ordinal))
            .Select(p => (p.GetProperty("name").GetString()!["qday:asset:property:".Length..], p.GetProperty("value").GetString()!))
            .ToArray();

        Assert.Equal([(string.Empty, "6"), ("B", "3"), ("Z", "5"), ("a", "1"), ("b", "2"), ("\u00E9", "4")], entries);
    }

    [Fact]
    public async Task A_key_of_the_dictionary_with_a_quote_and_a_colon_is_part_of_the_text_of_a_name_and_never_a_property_name()
    {
        var asset = AssetOf("a1", CryptoAssetKind.Key) with
        {
            Properties = new Dictionary<string, string> { ["we\"ird:key"] = "va\"lue:1" },
        };

        using var document = await WriteAsync(ReportOf(asset));
        var component = Component(document, "asset-1");

        Assert.Equal("va\"lue:1", Value(component, "qday:asset:property:we\"ird:key"));
        Assert.Equal(["type", "bom-ref", "name", "evidence", "cryptoProperties", "properties"], Names(component));
        Assert.DoesNotContain("we\"ird", string.Join(",", Names(document.RootElement)), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_property_of_the_dictionary_whose_value_is_null_is_left_out()
    {
        var asset = AssetOf("a1", CryptoAssetKind.Key) with
        {
            Properties = new Dictionary<string, string> { ["a"] = null!, ["b"] = "x" },
        };

        using var document = await WriteAsync(ReportOf(asset));

        Assert.Equal(["qday:asset:id", "qday:asset:kind", "qday:asset:remediability", "qday:location:provider", "qday:location:resourceType", "qday:location:resourceId", "qday:location:parentResourceId", "qday:location:accountId", "qday:location:scopeId", "qday:location:region", "qday:asset:property:b"], PropertyNames(Component(document, "asset-1")));
    }

    [Fact]
    public async Task The_same_algorithm_of_many_assets_is_one_component_in_the_order_of_first_use()
    {
        using var document = await WriteAsync(ReportOf(
            AssetOf("a1", CryptoAssetKind.Key, Use(Named("AES-256"), AlgorithmRole.Encryption)),
            AssetOf("a2", CryptoAssetKind.Key, Use(Named("AES-128"), AlgorithmRole.Encryption), Use(Named("AES-256"), AlgorithmRole.Encryption)),
            AssetOf("a3", CryptoAssetKind.Key, Use(Named("AES-128"), AlgorithmRole.Encryption))));

        Assert.Equal(["asset-1", "asset-2", "asset-3", "algorithm-1", "algorithm-2"], References(document));
        Assert.Equal(["AES-256", "AES-128"], AlgorithmComponents(document).Select(c => c.GetProperty("name").GetString()));
        Assert.Equal(["algorithm-2", "algorithm-1"], DependsOn(document, "asset-2"));
        Assert.Equal(["algorithm-2"], DependsOn(document, "asset-3"));
    }

    [Fact]
    public async Task An_asset_of_the_result_that_has_the_same_id_as_another_still_gets_its_own_component()
    {
        using var document = await WriteAsync(ReportOf(AssetOf("same", CryptoAssetKind.Key), AssetOf("same", CryptoAssetKind.Key)));

        Assert.Equal(["asset-1", "asset-2"], References(document));
    }
}

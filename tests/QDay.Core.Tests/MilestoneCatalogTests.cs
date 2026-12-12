// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using QDay.Core.Algorithms;
using QDay.Core.Milestones;
using QDay.Core.Model;

namespace QDay.Core.Tests;

/// <summary>Which dated milestones apply to an asset, and that they change nothing about its verdict.</summary>
public class MilestoneCatalogTests
{
    private const string Deprecated = "NIST-IR-8547-DEPRECATED-2030";
    private const string Disallowed = "NIST-IR-8547-DISALLOWED-2035";
    private const string Hash = "NIST-IR-8547-HASH-2030";
    private const string KeyEstablishment = "EO-14412-KEY-ESTABLISHMENT-2030";
    private const string Signatures = "EO-14412-SIGNATURES-2031";

    private static CryptoAlgorithm Named(string name)
    {
        Assert.True(AlgorithmCatalog.TryGetByName(name, out var algorithm), name);
        return algorithm;
    }

    private static CryptoAsset Asset(CryptoAssetKind kind, params AlgorithmUse[] uses) => new()
    {
        Id = "asset-1",
        Kind = kind,
        Name = "asset",
        Location = AssetLocation.Local("asset-1"),
        Algorithms = uses,
    };

    private static AlgorithmUse Use(CryptoAlgorithm algorithm, AlgorithmRole role) => new() { Algorithm = algorithm, Role = role };

    private static CryptoAsset Key(CryptoAlgorithm algorithm, AlgorithmRole role) => Asset(CryptoAssetKind.Key, Use(algorithm, role));

    private static CryptoAsset Certificate(CryptoAlgorithm key, CryptoAlgorithm signature) =>
        Asset(CryptoAssetKind.Certificate, Use(key, AlgorithmRole.PublicKey), Use(signature, AlgorithmRole.Signature));

    private static string[] Ids(CryptoAsset asset) => [.. asset.Milestones.Select(m => m.Id)];

    private static CryptoAlgorithm Signature(string oid, string? hash = null) => AlgorithmCatalog.FromSignatureOid(oid, hash);

    [Fact]
    public void The_catalog_is_as_of_the_day_it_was_checked_and_in_date_order()
    {
        Assert.Equal(new DateOnly(2026, 12, 12), MilestoneCatalog.AsOf);
        Assert.Equal(
            [Hash, Deprecated, KeyEstablishment, Signatures, Disallowed],
            MilestoneCatalog.All.Select(m => m.Id));
        Assert.Equal(MilestoneCatalog.All.OrderBy(m => m.Date).Select(m => m.Id), MilestoneCatalog.All.Select(m => m.Id));
    }

    [Fact]
    public void Each_milestone_has_the_date_the_sources_give()
    {
        var byId = MilestoneCatalog.All.ToDictionary(m => m.Id);

        Assert.Equal(new DateOnly(2030, 12, 31), byId[Hash].Date);
        Assert.Equal(MilestoneKind.Disallowed, byId[Hash].Kind);
        Assert.Equal(new DateOnly(2030, 12, 31), byId[Deprecated].Date);
        Assert.Equal(MilestoneKind.Deprecated, byId[Deprecated].Kind);
        Assert.Equal(new DateOnly(2035, 12, 31), byId[Disallowed].Date);
        Assert.Equal(MilestoneKind.Disallowed, byId[Disallowed].Kind);
        Assert.Equal(new DateOnly(2030, 12, 31), byId[KeyEstablishment].Date);
        Assert.Equal(MilestoneKind.MigrateBy, byId[KeyEstablishment].Kind);
        Assert.Equal(new DateOnly(2031, 12, 31), byId[Signatures].Date);
        Assert.Equal(MilestoneKind.MigrateBy, byId[Signatures].Kind);
    }

    [Fact]
    public void The_federal_milestones_say_who_they_apply_to()
    {
        var byId = MilestoneCatalog.All.ToDictionary(m => m.Id);

        Assert.Equal("US federal high value assets and high-impact systems", byId[KeyEstablishment].Scope);
        Assert.Equal("US federal high value assets and high-impact systems", byId[Signatures].Scope);
        Assert.Equal("Systems that follow NIST standards (US federal systems and FIPS-validated modules)", byId[Deprecated].Scope);
    }

    [Fact]
    public void Every_milestone_names_its_sources_and_the_catalog_lists_them_once()
    {
        Assert.All(MilestoneCatalog.All, m => Assert.NotEmpty(m.Sources));
        Assert.Equal(["NIST IR 8547 (October 2026)", "Executive Order 14412 (2026-06-22)", "OMB M-26-15 (2026-06-24)"], MilestoneCatalog.Sources.Select(s => s.Name));
        Assert.All(MilestoneCatalog.Sources, s => Assert.StartsWith("https://", s.Url, StringComparison.Ordinal));
        Assert.Equal(MilestoneCatalog.Sources.Count, MilestoneCatalog.Sources.Select(s => s.Url).Distinct().Count());
        Assert.All(MilestoneCatalog.All, m => Assert.All(m.Sources, s => Assert.Contains(s, MilestoneCatalog.Sources)));
    }

    [Fact]
    public void A_certificate_with_an_rsa_key_gets_the_nist_milestones_and_the_federal_signature_milestone()
    {
        var asset = Certificate(AlgorithmCatalog.Rsa(2048), Signature("1.2.840.113549.1.1.11"));

        Assert.Equal([Deprecated, Signatures, Disallowed], Ids(asset));
        Assert.Equal(Deprecated, asset.EarliestMilestone?.Id);
    }

    [Fact]
    public void A_certificate_with_an_elliptic_curve_key_gets_the_same_milestones()
    {
        var asset = Certificate(AlgorithmCatalog.EllipticCurve("P-256"), Signature("1.2.840.10045.4.3.2"));

        Assert.Equal([Deprecated, Signatures, Disallowed], Ids(asset));
    }

    [Fact]
    public void A_certificate_with_a_post_quantum_key_and_an_rsa_signature_is_still_vulnerable()
    {
        var asset = Certificate(Named("ML-DSA-65"), Signature("1.2.840.113549.1.1.11"));

        Assert.Equal([Deprecated, Signatures, Disallowed], Ids(asset));
    }

    [Theory]
    [InlineData(AlgorithmRole.KeyWrap)]
    [InlineData(AlgorithmRole.Encryption)]
    [InlineData(AlgorithmRole.KeyExchange)]
    public void A_key_that_establishes_keys_gets_the_federal_key_establishment_milestone(AlgorithmRole role)
    {
        var asset = Key(AlgorithmCatalog.Rsa(2048), role);

        Assert.Equal([Deprecated, KeyEstablishment, Disallowed], Ids(asset));
    }

    [Theory]
    [InlineData(AlgorithmRole.Signature)]
    [InlineData(AlgorithmRole.PublicKey)]
    [InlineData(AlgorithmRole.Integrity)]
    public void A_key_that_signs_gets_the_federal_signature_milestone_only(AlgorithmRole role)
    {
        var asset = Key(AlgorithmCatalog.EllipticCurve("P-384"), role);

        Assert.Equal([Deprecated, Signatures, Disallowed], Ids(asset));
    }

    [Fact]
    public void A_key_with_no_known_role_gets_both_federal_milestones_because_either_may_apply()
    {
        var asset = Key(AlgorithmCatalog.Rsa(2048), AlgorithmRole.Unknown);

        Assert.Equal([Deprecated, KeyEstablishment, Signatures, Disallowed], Ids(asset));
    }

    [Theory]
    [InlineData("1.2.840.10046.2.1")]
    [InlineData("1.3.101.110")]
    [InlineData("1.3.101.111")]
    public void Diffie_hellman_and_x25519_and_x448_establish_keys_whatever_their_role(string oid)
    {
        var algorithm = AlgorithmCatalog.FromPublicKeyOid(oid, 2048);
        Assert.Equal(QuantumSafety.Vulnerable, algorithm.Safety);

        // As the public key of a certificate: key establishment next to the signature, whatever the role.
        Assert.Equal([Deprecated, KeyEstablishment, Signatures, Disallowed], Ids(Certificate(algorithm, Signature("1.2.840.113549.1.1.11"))));
        foreach (var role in new[] { AlgorithmRole.PublicKey, AlgorithmRole.Signature, AlgorithmRole.Unknown, AlgorithmRole.KeyExchange })
        {
            Assert.Contains(KeyEstablishment, Ids(Key(algorithm, role)));
        }
    }

    [Fact]
    public void A_diffie_hellman_key_on_its_own_never_gets_the_signature_milestone()
    {
        Assert.Equal([Deprecated, KeyEstablishment, Disallowed], Ids(Key(AlgorithmCatalog.FromPublicKeyOid("1.3.101.110"), AlgorithmRole.PublicKey)));
        Assert.Equal([Deprecated, KeyEstablishment, Disallowed], Ids(Key(AlgorithmCatalog.FromPublicKeyOid("1.2.840.10046.2.1", 2048), AlgorithmRole.Signature)));
    }

    [Fact]
    public void Dsa_gets_the_federal_milestones_but_not_the_two_nist_ones()
    {
        var algorithm = AlgorithmCatalog.FromPublicKeyOid("1.2.840.10040.4.1", 2048);
        Assert.Equal(AlgorithmFamily.Dsa, algorithm.Family);

        Assert.Equal([Signatures], Ids(Key(algorithm, AlgorithmRole.Signature)));
        // A DSA certificate signed with SHA-1 gets the hash milestone, which is about the hash and not about the algorithm.
        Assert.Equal([Hash, Signatures], Ids(Certificate(algorithm, Signature("1.2.840.10040.4.3"))));
    }

    [Fact]
    public void An_asset_with_both_roles_gets_both_federal_milestones_once()
    {
        var asset = Asset(
            CryptoAssetKind.Key,
            Use(AlgorithmCatalog.Rsa(3072), AlgorithmRole.KeyWrap),
            Use(AlgorithmCatalog.Rsa(3072), AlgorithmRole.Signature));

        Assert.Equal([Deprecated, KeyEstablishment, Signatures, Disallowed], Ids(asset));
    }

    [Theory]
    [InlineData("1.2.840.113549.1.1.5", null)]
    [InlineData("1.2.840.113549.1.1.14", null)]
    [InlineData("1.2.840.10045.4.1", null)]
    [InlineData("1.2.840.10045.4.3.1", null)]
    [InlineData("1.2.840.113549.1.1.10", "SHA-512/224")]
    [InlineData("1.2.840.113549.1.1.10", "sha512-224")]
    [InlineData("1.2.840.113549.1.1.10", "SHA3-224")]
    [InlineData("1.2.840.113549.1.1.10", "SHA-224")]
    public void A_signature_hash_that_is_disallowed_after_2030_gets_the_hash_milestone_first(string oid, string? hash)
    {
        var asset = Certificate(AlgorithmCatalog.Rsa(2048), Signature(oid, hash));

        Assert.Equal([Hash, Deprecated, Signatures, Disallowed], Ids(asset));
        Assert.Equal(Hash, asset.EarliestMilestone?.Id);
    }

    [Theory]
    [InlineData("1.2.840.113549.1.1.11", null)]
    [InlineData("1.2.840.113549.1.1.12", null)]
    [InlineData("1.2.840.10045.4.3.2", null)]
    [InlineData("1.2.840.113549.1.1.10", "SHA-256")]
    [InlineData("1.2.840.113549.1.1.10", "SHA3-256")]
    [InlineData("1.2.840.113549.1.1.10", "SHA-512")]
    [InlineData("1.2.840.113549.1.1.10", null)]
    public void A_stronger_or_unknown_hash_gets_no_hash_milestone(string oid, string? hash)
    {
        var asset = Certificate(AlgorithmCatalog.Rsa(2048), Signature(oid, hash));

        Assert.DoesNotContain(Hash, Ids(asset));
    }

    [Fact]
    public void The_hash_milestone_applies_to_an_asset_that_is_otherwise_quantum_safe_only_by_its_signature_hash()
    {
        // A made-up signature use with a short hash on a post-quantum scheme: the hash alone brings the milestone.
        var mlDsa = Named("ML-DSA-65");
        var withHash = new CryptoAlgorithm("ML-DSA-65+SHA-1", AlgorithmFamily.MlDsa, QuantumSafety.Safe, "The test made this up.", null, null, "SHA-1", null);
        var asset = Certificate(mlDsa, withHash);

        Assert.True(asset.IsQuantumSafe);
        Assert.Equal([Hash], Ids(asset));
    }

    [Fact]
    public void A_quantum_safe_asset_has_no_milestone()
    {
        Assert.Empty(Key(Named("ML-DSA-65"), AlgorithmRole.Signature).Milestones);
        Assert.Empty(Key(Named("ML-KEM-768"), AlgorithmRole.KeyExchange).Milestones);
        Assert.Empty(Certificate(Named("ML-DSA-65"), Named("ML-DSA-65")).Milestones);
        Assert.Null(Key(Named("ML-DSA-65"), AlgorithmRole.Signature).EarliestMilestone);
    }

    [Fact]
    public void An_algorithm_that_is_not_recognised_gets_no_date_but_is_not_quantum_safe()
    {
        var asset = Key(AlgorithmCatalog.FromPublicKeyOid("1.2.3.4.5"), AlgorithmRole.Unknown);

        Assert.False(asset.IsQuantumSafe);
        Assert.Empty(asset.Milestones);
    }

    [Fact]
    public void A_weakened_or_hybrid_algorithm_gets_no_milestone()
    {
        Assert.Empty(Key(Named("AES-128"), AlgorithmRole.Encryption).Milestones);
        Assert.Empty(Key(Named("X25519MLKEM768"), AlgorithmRole.KeyExchange).Milestones);
    }

    [Fact]
    public void An_asset_without_algorithms_has_no_milestone()
    {
        Assert.Empty(Asset(CryptoAssetKind.Key).Milestones);
    }

    [Fact]
    public void Milestones_change_neither_the_verdict_nor_equality()
    {
        var first = Key(AlgorithmCatalog.Rsa(2048), AlgorithmRole.KeyWrap);
        var second = first with { };

        Assert.Equal(QuantumSafety.Vulnerable, first.Safety);
        Assert.False(first.IsQuantumSafe);
        Assert.Equal(first, second);
    }

    [Fact]
    public void Tally_counts_the_assets_of_each_milestone_in_the_order_of_the_catalog()
    {
        var tally = MilestoneCatalog.Tally(
        [
            Certificate(AlgorithmCatalog.Rsa(2048), Signature("1.2.840.113549.1.1.5")),
            Key(AlgorithmCatalog.Rsa(2048), AlgorithmRole.KeyWrap),
            Key(Named("ML-DSA-65"), AlgorithmRole.Signature),
        ]);

        Assert.Equal(MilestoneCatalog.All.Select(m => m.Id), tally.Select(t => t.Milestone.Id));
        Assert.Equal([1, 2, 1, 1, 2], tally.Select(t => t.Assets));
        Assert.Throws<ArgumentNullException>(() => MilestoneCatalog.Tally(null!));
        Assert.Throws<ArgumentNullException>(() => MilestoneCatalog.For(null!));
    }

    [Fact]
    public void Tally_of_nothing_is_zero_for_every_milestone()
    {
        Assert.All(MilestoneCatalog.Tally([]), t => Assert.Equal(0, t.Assets));
    }
}

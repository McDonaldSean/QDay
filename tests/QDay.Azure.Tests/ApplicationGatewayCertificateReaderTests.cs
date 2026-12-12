// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Microsoft.Extensions.Logging.Abstractions;

using QDay.Azure.Internal;
using QDay.Core.Algorithms;
using QDay.Core.Model;
using QDay.Core.Scoring;

namespace QDay.Azure.Tests;

public class ApplicationGatewayCertificateReaderTests
{
    private const string ProviderName = "test-provider";
    private const string ScopeId = "/subscriptions/00000000-0000-0000-0000-00000000000a";
    private const string GatewayId = ScopeId + "/resourceGroups/example-group/providers/Microsoft.Network/applicationGateways/gw-example";
    private const string CertificateType = "Microsoft.Network/applicationGateways/sslCertificates";

    private static readonly byte[] RsaCertificate = PublicCertBundles.Rsa();
    private static readonly byte[] EcCertificate = PublicCertBundles.Ec();

    private static ApplicationGatewayCertificateRecord Uploaded(string? name, params byte[][] certificates) => new() { Name = name, PublicCertData = PublicCertBundles.Of(certificates) };

    private const string VaultHost = "kv-example.vault.azure.net";
    private const string SecretId = "https://" + VaultHost + "/secrets/from-vault";

    private static Task<ApplicationGatewayReadResult> Read(params ApplicationGatewayCertificateRecord[] certificates) => Read(Gateway(certificates));

    private static Task<ApplicationGatewayReadResult> Read(ApplicationGatewayRecord gateway, Func<KeyVaultCertificateReference, Task<VaultCertificateRead>>? vault = null) =>
        ApplicationGatewayCertificateReader.ReadAsync(
            gateway,
            ProviderName,
            ScopeId,
            "00000000-0000-0000-0000-0000000000ff",
            ResolvedEnvironment.Public,
            (reference, _) => (vault ?? (_ => throw new InvalidOperationException("No vault is read in this test.")))(reference),
            NullLogger.Instance,
            TestContext.Current.CancellationToken);

    private static ApplicationGatewayRecord Gateway(params ApplicationGatewayCertificateRecord[] certificates) => new()
    {
        Id = GatewayId,
        Name = "gw-example",
        Location = "westus",
        SubscriptionId = "00000000-0000-0000-0000-00000000000a",
        TenantId = "00000000-0000-0000-0000-000000000002",
        Certificates = certificates,
    };

    private static SkippedResource Skip(string resourceId, string code) => new()
    {
        ProviderName = ProviderName,
        ResourceId = resourceId,
        ResourceType = CertificateType,
        Reason = SkipReason.Unsupported,
        ErrorCode = code,
    };

    [Fact]
    public async Task An_RSA_listener_certificate_is_reported_as_not_safe_with_its_own_resource_id()
    {
        var result = await Read(Uploaded("listener", RsaCertificate));

        Assert.Empty(result.Skipped);
        var asset = Assert.Single(result.Assets);
        Assert.Equal(GatewayId + "/sslCertificates/listener", asset.Id);
        Assert.Equal(asset.Id, asset.Location.ResourceId);
        Assert.Equal("gw-example/listener", asset.Name);
        Assert.Equal(CryptoAssetKind.Certificate, asset.Kind);
        Assert.Equal("RSA-2048", asset.Algorithms[0].Algorithm.Name);
        Assert.Equal(QuantumSafety.Vulnerable, asset.Algorithms[0].Algorithm.Safety);
        Assert.Equal(QuantumSafety.Vulnerable, asset.Safety);
        Assert.Contains("listener-rsa.example.test", asset.Certificate!.Subject, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_elliptic_curve_listener_certificate_is_reported_as_not_safe()
    {
        var result = await Read(Uploaded("listener", EcCertificate));

        var asset = Assert.Single(result.Assets);
        Assert.Equal("EC-P-256", asset.Algorithms[0].Algorithm.Name);
        Assert.Equal(QuantumSafety.Vulnerable, asset.Safety);
    }

    [Fact]
    public async Task The_location_of_the_asset_is_that_of_the_gateway()
    {
        var asset = Assert.Single((await Read(Uploaded("listener", RsaCertificate))).Assets);

        Assert.Equal(
            new AssetLocation
            {
                ProviderId = "azure",
                ResourceId = GatewayId + "/sslCertificates/listener",
                ResourceType = CertificateType,
                AccountId = "00000000-0000-0000-0000-000000000002",
                ScopeId = ScopeId,
                ParentResourceId = GatewayId,
                Region = "westus",
            },
            asset.Location);
    }

    [Fact]
    public async Task A_gateway_without_a_tenant_takes_the_tenant_of_the_scope()
    {
        var gateway = Gateway(Uploaded("listener", RsaCertificate)) with { TenantId = null };

        var asset = Assert.Single((await Read(gateway)).Assets);

        Assert.Equal("00000000-0000-0000-0000-0000000000ff", asset.Location.AccountId);
    }

    [Fact]
    public async Task Only_the_end_entity_certificate_of_a_bundle_with_a_chain_is_reported_whatever_the_order()
    {
        var (leaf, intermediate, root) = PublicCertBundles.Chain();

        foreach (var order in new[] { new[] { leaf, intermediate, root }, [root, intermediate, leaf], [intermediate, root, leaf] })
        {
            var result = await Read(Uploaded("listener", order));

            var asset = Assert.Single(result.Assets);
            Assert.Empty(result.Skipped);
            Assert.Contains("listener.example.test", asset.Certificate!.Subject, StringComparison.Ordinal);
            Assert.False(asset.Certificate.IsCertificateAuthority);
        }
    }

    [Fact]
    public async Task Entries_without_a_valid_name_have_distinct_ids_that_follow_their_position_and_cannot_be_a_valid_name()
    {
        var result = await Read(
            new ApplicationGatewayCertificateRecord { Index = 5, Name = null },
            new ApplicationGatewayCertificateRecord { Index = 2, Name = null },
            new ApplicationGatewayCertificateRecord { Index = 0, Name = "valid" });

        Assert.Equal(
            [GatewayId + "/sslCertificates/valid", GatewayId + "/sslCertificates[2]", GatewayId + "/sslCertificates[5]"],
            result.Skipped.Select(skipped => skipped.ResourceId));
        Assert.False(ApplicationGatewayRecord.IsValidCertificateName("[2]"));
    }

    [Fact]
    public async Task A_certificate_that_the_bundle_holds_twice_is_the_end_entity()
    {
        var result = await Read(Uploaded("listener", RsaCertificate, RsaCertificate));

        Assert.Single(result.Assets);
        Assert.Empty(result.Skipped);
    }

    [Fact]
    public async Task Two_certificates_that_do_not_issue_each_other_are_ambiguous_and_the_entry_is_skipped()
    {
        var result = await Read(Uploaded("listener", RsaCertificate, EcCertificate));

        Assert.Empty(result.Assets);
        Assert.Equal([Skip(GatewayId + "/sslCertificates/listener", "AmbiguousEndEntity")], result.Skipped);
    }

    [Fact]
    public async Task An_entry_from_key_vault_that_has_public_data_is_inspected_from_the_data_and_the_vault_is_not_read()
    {
        var entry = Uploaded("from-vault", RsaCertificate) with { HasKeyVaultSecret = true, KeyVaultSecretId = SecretId };

        var result = await Read(Gateway(entry));

        Assert.Single(result.Assets);
        Assert.Empty(result.Skipped);
    }

    [Fact]
    public async Task A_certificate_that_a_gateway_takes_from_a_vault_is_read_from_the_vault_and_reported_under_the_gateway_with_its_source()
    {
        List<KeyVaultCertificateReference> asked = [];
        var entry = new ApplicationGatewayCertificateRecord { Name = "from-vault", HasKeyVaultSecret = true, KeyVaultSecretId = SecretId };

        var result = await Read(
            Gateway(entry),
            reference =>
            {
                asked.Add(reference);
                return Task.FromResult(new VaultCertificateRead { Cer = RsaCertificate });
            });

        Assert.Equal([new KeyVaultCertificateReference(VaultHost, "from-vault", null)], asked);
        Assert.Empty(result.Skipped);
        var asset = Assert.Single(result.Assets);
        Assert.Equal(GatewayId + "/sslCertificates/from-vault", asset.Id);
        Assert.Equal("gw-example/from-vault", asset.Name);
        Assert.Equal(GatewayId, asset.Location.ParentResourceId);
        Assert.Equal(CertificateType, asset.Location.ResourceType);
        Assert.Equal(QuantumSafety.Vulnerable, asset.Safety);
        Assert.Equal("RSA-2048", asset.Algorithms[0].Algorithm.Name);
        Assert.Equal("https://" + VaultHost + "/certificates/from-vault", asset.Properties["azure.applicationGateway.keyVaultCertificate"]);
    }

    [Fact]
    public async Task An_elliptic_curve_certificate_from_a_vault_is_reported_as_not_safe_and_a_version_is_in_its_source()
    {
        var version = "0123456789abcdef0123456789abcdef";
        List<KeyVaultCertificateReference> asked = [];
        var entry = new ApplicationGatewayCertificateRecord { Name = "from-vault", HasKeyVaultSecret = true, KeyVaultSecretId = SecretId + "/" + version };

        var result = await Read(
            Gateway(entry),
            reference =>
            {
                asked.Add(reference);
                return Task.FromResult(new VaultCertificateRead { Cer = EcCertificate });
            });

        Assert.Equal([new KeyVaultCertificateReference(VaultHost, "from-vault", version)], asked);
        var asset = Assert.Single(result.Assets);
        Assert.Equal("EC-P-256", asset.Algorithms[0].Algorithm.Name);
        Assert.Equal(QuantumSafety.Vulnerable, asset.Safety);
        Assert.Equal("https://" + VaultHost + "/certificates/from-vault/" + version, asset.Properties["azure.applicationGateway.keyVaultCertificate"]);
    }

    [Fact]
    public async Task A_vault_that_cannot_be_read_skips_the_entry_with_the_reason_and_the_code_of_the_failure()
    {
        var entry = new ApplicationGatewayCertificateRecord { Name = "from-vault", HasKeyVaultSecret = true, KeyVaultSecretId = SecretId };

        var result = await Read(Gateway(entry), _ => Task.FromResult(new VaultCertificateRead { Reason = SkipReason.Forbidden, Code = "ForbiddenByRbac" }));

        Assert.Empty(result.Assets);
        Assert.Equal(
            new SkippedResource { ProviderName = ProviderName, ResourceId = GatewayId + "/sslCertificates/from-vault", ResourceType = CertificateType, Reason = SkipReason.Forbidden, ErrorCode = "ForbiddenByRbac" },
            Assert.Single(result.Skipped));
    }

    [Fact]
    public async Task Bytes_from_a_vault_that_are_not_a_certificate_skip_the_entry()
    {
        var entry = new ApplicationGatewayCertificateRecord { Name = "from-vault", HasKeyVaultSecret = true, KeyVaultSecretId = SecretId };

        var result = await Read(Gateway(entry), _ => Task.FromResult(new VaultCertificateRead { Cer = [1, 2, 3] }));

        Assert.Equal([Skip(GatewayId + "/sslCertificates/from-vault", "UnreadableCertificate")], result.Skipped);
        Assert.Empty(result.Assets);
    }

    [Theory]
    [InlineData("http://kv-example.vault.azure.net/secrets/from-vault")]
    [InlineData("https://other.example.test/secrets/from-vault")]
    [InlineData("https://kv-example.vault.azure.net:8443/secrets/from-vault")]
    [InlineData("https://kv-example.vault.azure.net/keys/from-vault")]
    [InlineData("not a url")]
    public async Task A_reference_that_does_not_pass_is_skipped_and_no_vault_is_read(string secretId)
    {
        var entry = new ApplicationGatewayCertificateRecord { Name = "from-vault", HasKeyVaultSecret = true, KeyVaultSecretId = secretId };

        var result = await Read(Gateway(entry));

        Assert.Equal([Skip(GatewayId + "/sslCertificates/from-vault", "InvalidKeyVaultReference")], result.Skipped);
        Assert.Empty(result.Assets);
    }

    [Fact]
    public async Task A_secret_id_that_was_present_and_not_clean_text_is_an_invalid_reference()
    {
        var entry = new ApplicationGatewayCertificateRecord { Name = "from-vault", HasKeyVaultSecret = true, KeyVaultSecretId = null };

        var result = await Read(Gateway(entry));

        Assert.Equal([Skip(GatewayId + "/sslCertificates/from-vault", "InvalidKeyVaultReference")], result.Skipped);
    }

    [Fact]
    public async Task An_entry_with_neither_public_data_nor_a_key_vault_secret_is_skipped()
    {
        var result = await Read(new ApplicationGatewayCertificateRecord { Name = "empty" });

        Assert.Equal([Skip(GatewayId + "/sslCertificates/empty", "NoCertificateContent")], result.Skipped);
        Assert.Empty(result.Assets);
    }

    [Fact]
    public async Task An_entry_without_a_valid_name_is_skipped_and_its_name_is_used_nowhere()
    {
        var result = await Read(new ApplicationGatewayCertificateRecord { Index = 3, Name = null, PublicCertData = PublicCertBundles.Of(RsaCertificate) });

        Assert.Empty(result.Assets);
        Assert.Equal([Skip(GatewayId + "/sslCertificates[3]", "InvalidCertificateName")], result.Skipped);
    }

    [Fact]
    public async Task A_name_that_an_earlier_entry_has_in_another_casing_is_skipped_as_a_duplicate()
    {
        var result = await Read(Uploaded("Listener", RsaCertificate), Uploaded("listener", EcCertificate));

        Assert.Equal(GatewayId + "/sslCertificates/Listener", Assert.Single(result.Assets).Id);
        Assert.Equal([Skip(GatewayId + "/sslCertificates/listener", "DuplicateCertificateName")], result.Skipped);
    }

    [Fact]
    public async Task Public_data_that_is_not_a_bundle_is_skipped_and_the_others_are_still_read()
    {
        var result = await Read(
            new ApplicationGatewayCertificateRecord { Name = "garbage", PublicCertData = "not base64 at all!" },
            Uploaded("good", RsaCertificate));

        Assert.Equal(GatewayId + "/sslCertificates/good", Assert.Single(result.Assets).Id);
        Assert.Equal([Skip(GatewayId + "/sslCertificates/garbage", "UnreadableCertificateData")], result.Skipped);
    }

    [Fact]
    public async Task A_bundle_without_a_certificate_is_skipped_with_that_code()
    {
        var result = await Read(new ApplicationGatewayCertificateRecord { Name = "empty-bundle", PublicCertData = Convert.ToBase64String(PublicCertBundles.Bundle()) });

        Assert.Equal([Skip(GatewayId + "/sslCertificates/empty-bundle", "NoCertificateInBundle")], result.Skipped);
    }

    [Fact]
    public async Task A_certificate_in_a_bundle_that_cannot_be_loaded_is_skipped()
    {
        // A SEQUENCE is a plausible certificate to the bundle reader, and is not one to the loader.
        var notACertificate = new AsnWriter(AsnEncodingRules.DER);
        using (notACertificate.PushSequence())
        {
            notACertificate.WriteInteger(7);
        }

        var result = await Read(Uploaded("broken", notACertificate.Encode()));

        Assert.Equal([Skip(GatewayId + "/sslCertificates/broken", "UnreadableCertificate")], result.Skipped);
        Assert.Empty(result.Assets);
    }

    [Fact]
    public async Task The_result_is_in_the_order_of_the_names_whatever_the_order_of_the_service()
    {
        var entries = new[]
        {
            Uploaded("zeta", EcCertificate),
            new ApplicationGatewayCertificateRecord { Index = 1, Name = null, PublicCertData = "AAAA" },
            Uploaded("alpha", RsaCertificate),
            new ApplicationGatewayCertificateRecord { Index = 3, Name = "middle" },
            Uploaded("Beta", RsaCertificate),
        };

        var forwards = await Read(entries);
        var backwards = await Read([.. entries.Reverse()]);

        string[] assets = ["gw-example/Beta", "gw-example/alpha", "gw-example/zeta"];
        Assert.Equal(assets, forwards.Assets.Select(asset => asset.Name));
        Assert.Equal(assets, backwards.Assets.Select(asset => asset.Name));
        Assert.Equal(forwards.Skipped.Select(skipped => skipped.ResourceId), backwards.Skipped.Select(skipped => skipped.ResourceId));
        Assert.Equal([GatewayId + "/sslCertificates/middle", GatewayId + "/sslCertificates[1]"], forwards.Skipped.Select(skipped => skipped.ResourceId));
    }

    [Fact]
    public async Task A_certificate_that_is_read_has_the_findings_of_a_certificate_of_a_key_vault()
    {
        // The same inspector and the same finding rules as a Key Vault certificate: an RSA key is a QDAY1001 finding of a certificate.
        var asset = Assert.Single((await Read(Uploaded("listener", RsaCertificate))).Assets);

        var findings = new FindingEvaluator(timeProvider: new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero))).Evaluate(asset);

        var finding = Assert.Single(findings);
        Assert.Equal("QDAY1001", finding.RuleId);
        Assert.False(asset.IsQuantumSafe);
    }

    [Fact]
    public async Task A_leaf_next_to_a_root_whose_intermediate_is_missing_is_the_end_entity()
    {
        var (leaf, _, root) = PublicCertBundles.Chain();

        foreach (var order in new[] { new[] { leaf, root }, [root, leaf] })
        {
            var asset = Assert.Single((await Read(Uploaded("listener", order))).Assets);

            Assert.Contains("listener.example.test", asset.Certificate!.Subject, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task An_intermediate_and_a_root_without_a_leaf_have_no_end_entity_and_nothing_is_reported()
    {
        var (_, intermediate, root) = PublicCertBundles.Chain();

        var result = await Read(Uploaded("listener", intermediate, root));

        Assert.Empty(result.Assets);
        Assert.Equal([Skip(GatewayId + "/sslCertificates/listener", "NoEndEntity")], result.Skipped);
    }

    [Fact]
    public async Task A_single_self_signed_certificate_alone_in_a_bundle_is_reported_also_when_it_is_a_certificate_authority()
    {
        var (_, _, root) = PublicCertBundles.Chain();

        Assert.Single((await Read(Uploaded("selfsigned", RsaCertificate))).Assets);
        var asset = Assert.Single((await Read(Uploaded("root", root))).Assets);
        Assert.True(asset.Certificate!.IsCertificateAuthority);
    }

    [Fact]
    public async Task Two_leaves_are_ambiguous_also_when_a_chain_is_next_to_them()
    {
        var (first, second, intermediate) = PublicCertBundles.TwoLeaves();

        var result = await Read(Uploaded("listener", first, second, intermediate));

        Assert.Empty(result.Assets);
        Assert.Equal([Skip(GatewayId + "/sslCertificates/listener", "AmbiguousEndEntity")], result.Skipped);
    }

    [Fact]
    public async Task A_chain_certificate_that_cannot_be_read_does_not_make_the_entry_unreadable()
    {
        var (leaf, intermediate, _) = PublicCertBundles.Chain();
        var junk = new AsnWriter(AsnEncodingRules.DER);
        using (junk.PushSequence())
        {
            junk.WriteInteger(7);
        }

        var asset = Assert.Single((await Read(Uploaded("listener", leaf, intermediate, junk.Encode()))).Assets);

        Assert.Contains("listener.example.test", asset.Certificate!.Subject, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_chain_certificate_that_is_well_formed_but_cannot_be_loaded_is_never_loaded()
    {
        // The intermediate has its dates damaged. The names and the flag are read from it, and the platform is never asked to load it.
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Another system loads a certificate with damaged dates.");
        var (leaf, intermediate, _) = PublicCertBundles.Chain();
        var damaged = intermediate.ToArray();
        var at = damaged.AsSpan().IndexOf("260101000000Z"u8);
        Assert.True(at > 0);
        "XXXXXXXXXXXXX"u8.CopyTo(damaged.AsSpan(at));
        Assert.ThrowsAny<CryptographicException>(() => X509CertificateLoader.LoadCertificate(damaged));

        var asset = Assert.Single((await Read(Uploaded("listener", leaf, damaged))).Assets);

        Assert.Contains("listener.example.test", asset.Certificate!.Subject, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_bundle_where_the_chosen_certificate_cannot_be_loaded_is_unreadable()
    {
        var damaged = RsaCertificate.ToArray();
        var at = damaged.AsSpan().IndexOf("260101000000Z"u8);
        Assert.True(at > 0);
        "XXXXXXXXXXXXX"u8.CopyTo(damaged.AsSpan(at));

        var result = await Read(Uploaded("listener", damaged));

        Assert.Equal([Skip(GatewayId + "/sslCertificates/listener", "UnreadableCertificate")], result.Skipped);
        Assert.Empty(result.Assets);
    }

    [Fact]
    public async Task A_caller_that_cancelled_gets_the_cancellation()
    {
        using var source = new CancellationTokenSource();
        await source.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            ApplicationGatewayCertificateReader.ReadAsync(Gateway(Uploaded("listener", RsaCertificate)), ProviderName, ScopeId, null, ResolvedEnvironment.Public, (_, _) => throw new InvalidOperationException("No vault."), NullLogger.Instance, source.Token));
    }

    [Fact]
    public void The_bytes_that_were_read_are_the_certificate_of_the_test()
    {
        // Guards the helper: the certificate of the bundle is the one the test made.
        var text = PublicCertBundles.Of(RsaCertificate);
        Assert.True(Pkcs7CertificateBundle.TryRead(text, out var certificates, out _));
        using var loaded = X509CertificateLoader.LoadCertificate(certificates[0]);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(RsaCertificate)), Convert.ToHexString(SHA256.HashData(loaded.RawData)));
    }
}

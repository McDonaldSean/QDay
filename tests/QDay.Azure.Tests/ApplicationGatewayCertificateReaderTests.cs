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

    private static ApplicationGatewayReadResult Read(params ApplicationGatewayCertificateRecord[] certificates) => Read(Gateway(certificates));

    private static ApplicationGatewayReadResult Read(ApplicationGatewayRecord gateway) =>
        ApplicationGatewayCertificateReader.Read(gateway, ProviderName, ScopeId, "00000000-0000-0000-0000-0000000000ff", NullLogger.Instance, TestContext.Current.CancellationToken);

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
    public void An_RSA_listener_certificate_is_reported_as_not_safe_with_its_own_resource_id()
    {
        var result = Read(Uploaded("listener", RsaCertificate));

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
    public void An_elliptic_curve_listener_certificate_is_reported_as_not_safe()
    {
        var result = Read(Uploaded("listener", EcCertificate));

        var asset = Assert.Single(result.Assets);
        Assert.Equal("EC-P-256", asset.Algorithms[0].Algorithm.Name);
        Assert.Equal(QuantumSafety.Vulnerable, asset.Safety);
    }

    [Fact]
    public void The_location_of_the_asset_is_that_of_the_gateway()
    {
        var asset = Assert.Single(Read(Uploaded("listener", RsaCertificate)).Assets);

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
    public void A_gateway_without_a_tenant_takes_the_tenant_of_the_scope()
    {
        var gateway = Gateway(Uploaded("listener", RsaCertificate)) with { TenantId = null };

        var asset = Assert.Single(Read(gateway).Assets);

        Assert.Equal("00000000-0000-0000-0000-0000000000ff", asset.Location.AccountId);
    }

    [Fact]
    public void Only_the_end_entity_certificate_of_a_bundle_with_a_chain_is_reported_whatever_the_order()
    {
        var (leaf, intermediate, root) = PublicCertBundles.Chain();

        foreach (var order in new[] { new[] { leaf, intermediate, root }, [root, intermediate, leaf], [intermediate, root, leaf] })
        {
            var result = Read(Uploaded("listener", order));

            var asset = Assert.Single(result.Assets);
            Assert.Empty(result.Skipped);
            Assert.Contains("listener.example.test", asset.Certificate!.Subject, StringComparison.Ordinal);
            Assert.False(asset.Certificate.IsCertificateAuthority);
        }
    }

    [Fact]
    public void A_certificate_that_the_bundle_holds_twice_is_the_end_entity()
    {
        var result = Read(Uploaded("listener", RsaCertificate, RsaCertificate));

        Assert.Single(result.Assets);
        Assert.Empty(result.Skipped);
    }

    [Fact]
    public void Two_certificates_that_do_not_issue_each_other_are_ambiguous_and_the_entry_is_skipped()
    {
        var result = Read(Uploaded("listener", RsaCertificate, EcCertificate));

        Assert.Empty(result.Assets);
        Assert.Equal([Skip(GatewayId + "/sslCertificates/listener", "AmbiguousEndEntity")], result.Skipped);
    }

    [Fact]
    public void An_entry_held_in_key_vault_without_public_data_is_skipped_with_that_reason()
    {
        var result = Read(new ApplicationGatewayCertificateRecord { Name = "from-vault", HasKeyVaultSecret = true });

        Assert.Empty(result.Assets);
        Assert.Equal([Skip(GatewayId + "/sslCertificates/from-vault", "HeldInKeyVault")], result.Skipped);
    }

    [Fact]
    public void An_entry_from_key_vault_that_has_public_data_is_inspected()
    {
        var entry = Uploaded("from-vault", RsaCertificate) with { HasKeyVaultSecret = true };

        var result = Read(entry);

        Assert.Single(result.Assets);
        Assert.Empty(result.Skipped);
    }

    [Fact]
    public void An_entry_with_neither_public_data_nor_a_key_vault_secret_is_skipped()
    {
        var result = Read(new ApplicationGatewayCertificateRecord { Name = "empty" });

        Assert.Equal([Skip(GatewayId + "/sslCertificates/empty", "NoCertificateContent")], result.Skipped);
        Assert.Empty(result.Assets);
    }

    [Fact]
    public void An_entry_without_a_valid_name_is_skipped_and_its_name_is_used_nowhere()
    {
        var result = Read(new ApplicationGatewayCertificateRecord { Name = null, PublicCertData = PublicCertBundles.Of(RsaCertificate) });

        Assert.Empty(result.Assets);
        Assert.Equal([Skip(GatewayId + "/sslCertificates", "InvalidCertificateName")], result.Skipped);
    }

    [Fact]
    public void A_name_that_an_earlier_entry_has_in_another_casing_is_skipped_as_a_duplicate()
    {
        var result = Read(Uploaded("Listener", RsaCertificate), Uploaded("listener", EcCertificate));

        Assert.Equal(GatewayId + "/sslCertificates/Listener", Assert.Single(result.Assets).Id);
        Assert.Equal([Skip(GatewayId + "/sslCertificates/listener", "DuplicateCertificateName")], result.Skipped);
    }

    [Fact]
    public void Public_data_that_is_not_a_bundle_is_skipped_and_the_others_are_still_read()
    {
        var result = Read(
            new ApplicationGatewayCertificateRecord { Name = "garbage", PublicCertData = "not base64 at all!" },
            Uploaded("good", RsaCertificate));

        Assert.Equal(GatewayId + "/sslCertificates/good", Assert.Single(result.Assets).Id);
        Assert.Equal([Skip(GatewayId + "/sslCertificates/garbage", "UnreadableCertificateData")], result.Skipped);
    }

    [Fact]
    public void A_bundle_without_a_certificate_is_skipped_with_that_code()
    {
        var result = Read(new ApplicationGatewayCertificateRecord { Name = "empty-bundle", PublicCertData = Convert.ToBase64String(PublicCertBundles.Bundle()) });

        Assert.Equal([Skip(GatewayId + "/sslCertificates/empty-bundle", "NoCertificateInBundle")], result.Skipped);
    }

    [Fact]
    public void A_certificate_in_a_bundle_that_cannot_be_loaded_is_skipped()
    {
        // A SEQUENCE is a plausible certificate to the bundle reader, and is not one to the loader.
        var notACertificate = new AsnWriter(AsnEncodingRules.DER);
        using (notACertificate.PushSequence())
        {
            notACertificate.WriteInteger(7);
        }

        var result = Read(Uploaded("broken", notACertificate.Encode()));

        Assert.Equal([Skip(GatewayId + "/sslCertificates/broken", "UnreadableCertificate")], result.Skipped);
        Assert.Empty(result.Assets);
    }

    [Fact]
    public void The_result_is_in_the_order_of_the_names_whatever_the_order_of_the_service()
    {
        var entries = new[]
        {
            Uploaded("zeta", EcCertificate),
            new ApplicationGatewayCertificateRecord { Name = null, PublicCertData = "AAAA" },
            Uploaded("alpha", RsaCertificate),
            new ApplicationGatewayCertificateRecord { Name = "middle", HasKeyVaultSecret = true },
            Uploaded("Beta", RsaCertificate),
        };

        var forwards = Read(entries);
        var backwards = Read([.. entries.Reverse()]);

        string[] assets = ["gw-example/Beta", "gw-example/alpha", "gw-example/zeta"];
        Assert.Equal(assets, forwards.Assets.Select(asset => asset.Name));
        Assert.Equal(assets, backwards.Assets.Select(asset => asset.Name));
        Assert.Equal(forwards.Skipped.Select(skipped => skipped.ResourceId), backwards.Skipped.Select(skipped => skipped.ResourceId));
        Assert.Equal([GatewayId + "/sslCertificates/middle", GatewayId + "/sslCertificates"], forwards.Skipped.Select(skipped => skipped.ResourceId));
    }

    [Fact]
    public void A_certificate_that_is_read_has_the_findings_of_a_certificate_of_a_key_vault()
    {
        // The same inspector and the same finding rules as a Key Vault certificate: an RSA key is a QDAY1001 finding of a certificate.
        var asset = Assert.Single(Read(Uploaded("listener", RsaCertificate)).Assets);

        var findings = new FindingEvaluator(timeProvider: new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero))).Evaluate(asset);

        var finding = Assert.Single(findings);
        Assert.Equal("QDAY1001", finding.RuleId);
        Assert.False(asset.IsQuantumSafe);
    }

    [Fact]
    public void A_caller_that_cancelled_gets_the_cancellation()
    {
        using var source = new CancellationTokenSource();
        source.Cancel();

        Assert.Throws<OperationCanceledException>(() =>
            ApplicationGatewayCertificateReader.Read(Gateway(Uploaded("listener", RsaCertificate)), ProviderName, ScopeId, null, NullLogger.Instance, source.Token));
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

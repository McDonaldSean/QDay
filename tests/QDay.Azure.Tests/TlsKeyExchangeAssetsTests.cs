// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using QDay.Azure.Internal;
using QDay.Azure.Internal.Tls;
using QDay.Core.Algorithms;
using QDay.Core.Model;
using QDay.Core.Scoring;

namespace QDay.Azure.Tests;

public class TlsKeyExchangeAssetsTests
{
    private const string Subscription = "00000000-0000-0000-0000-00000000000a";
    private const string SiteId = "/subscriptions/" + Subscription + "/resourceGroups/example-group/providers/Microsoft.Web/sites/example-site";

    private static readonly TlsHostRecord Source = new() { Id = SiteId, Location = "westus", SubscriptionId = Subscription, Hosts = ["app.example.net"] };

    private static TlsProbeResult Retry(ushort group) => new() { Kind = TlsProbeKind.HelloRetryRequest, Version = 0x0304, Group = group };

    private static TlsProbeResult Alert(byte description) => new() { Kind = TlsProbeKind.Alert, AlertDescription = description };

    private static TlsProbeResult Tls12(TlsKeyExchange keyExchange) => new() { Kind = TlsProbeKind.ServerHello, Version = 0x0303, CipherSuite = 0xC02F, KeyExchange = keyExchange };

    private static TlsKeyExchangeAssets.Outcome Create(TlsProbeResult pqOnly, TlsProbeResult? full) =>
        TlsKeyExchangeAssets.Create("azure", Source, "app.example.net", "/subscriptions/" + Subscription, "00000000-0000-0000-0000-000000000002", pqOnly, full);

    [Fact]
    public void A_server_that_picks_a_hybrid_group_when_it_may_pick_any_is_transitional_and_not_safe()
    {
        var outcome = Create(Retry(TlsGroups.X25519MlKem768), Retry(TlsGroups.X25519MlKem768));

        var asset = outcome.Asset!;
        var use = Assert.Single(asset.Algorithms);
        Assert.Equal((AlgorithmRole.KeyExchange, "X25519MLKEM768", QuantumSafety.Transitional), (use.Role, use.Algorithm.Name, use.Algorithm.Safety));
        Assert.False(asset.IsQuantumSafe);
        Assert.Equal(CryptoAssetKind.Protocol, asset.Kind);
        Assert.Equal(Remediability.ProviderControlled, asset.Remediability);
        Assert.Equal("QDAY2004", Assert.Single(new FindingEvaluator().Evaluate(asset)).RuleId);
    }

    [Fact]
    public void A_server_that_picks_a_classical_group_is_vulnerable_even_though_it_supports_a_hybrid_one()
    {
        var outcome = Create(Retry(TlsGroups.X25519MlKem768), Retry(TlsGroups.X25519));

        var asset = outcome.Asset!;
        Assert.Equal(QuantumSafety.Vulnerable, asset.Safety);
        var finding = Assert.Single(new FindingEvaluator().Evaluate(asset));
        Assert.Equal(("QDAY2001", ExposureType.Confidentiality, FindingPriority.High), (finding.RuleId, finding.Exposure, finding.Priority));
        Assert.Contains(asset.Milestones, milestone => milestone.Id == "EO-14412-KEY-ESTABLISHMENT-2030");
        Assert.Equal("yes", asset.Properties["azure.tls.pqGroupSupported"]);
    }

    [Theory]
    [InlineData((int)TlsGroups.Secp256r1, "EC-P-256")]
    [InlineData((int)TlsGroups.Secp384r1, "EC-P-384")]
    [InlineData((int)TlsGroups.Secp521r1, "EC-P-521")]
    [InlineData((int)TlsGroups.X25519, "X25519")]
    [InlineData((int)TlsGroups.X448, "X448")]
    [InlineData((int)TlsGroups.SecP256r1MlKem768, "SecP256r1MLKEM768")]
    [InlineData((int)TlsGroups.SecP384r1MlKem1024, "SecP384r1MLKEM1024")]
    public void Each_group_is_classified_by_the_catalog(int group, string name)
    {
        var asset = Create(Alert(40), Retry((ushort)group)).Asset!;

        Assert.Equal(name, Assert.Single(asset.Algorithms).Algorithm.Name);
    }

    [Theory]
    [InlineData(1, "ECDHE")]
    [InlineData(2, "DHE")]
    [InlineData(3, "RSA")]
    public void A_tls_12_server_is_vulnerable_and_the_key_exchange_of_its_suite_is_named(int keyExchange, string name)
    {
        var asset = Create(Alert(40), Tls12((TlsKeyExchange)keyExchange)).Asset!;

        Assert.Equal(QuantumSafety.Vulnerable, asset.Safety);
        Assert.Equal(name, asset.Properties["azure.tls.keyExchange"]);
        Assert.Equal("TLS 1.2", asset.Properties["azure.tls.version"]);
        Assert.DoesNotContain("azure.tls.groupFullOffer", asset.Properties.Keys);
        Assert.Equal("no", asset.Properties["azure.tls.pqGroupSupported"]);
    }

    [Fact]
    public void The_asset_says_where_it_is_and_what_each_probe_found()
    {
        var asset = Create(Retry(TlsGroups.X25519MlKem768), Retry(TlsGroups.X25519MlKem768)).Asset!;

        Assert.Equal("tls://app.example.net:443", asset.Id);
        Assert.Equal(("app.example.net", "azure", SiteId, "westus"), (asset.Name, asset.Location.ProviderId, asset.Location.ParentResourceId, asset.Location.Region));
        Assert.Equal("00000000-0000-0000-0000-000000000002", asset.Location.AccountId);
        Assert.Equal(
            new Dictionary<string, string>
            {
                ["azure.tls.host"] = "app.example.net",
                ["azure.tls.sourceResourceId"] = SiteId,
                ["azure.tls.version"] = "TLS 1.3",
                ["azure.tls.keyExchange"] = "X25519MLKEM768",
                ["azure.tls.resultPqOnlyOffer"] = "hrr",
                ["azure.tls.resultFullOffer"] = "hrr",
                ["azure.tls.groupPqOnlyOffer"] = "X25519MLKEM768",
                ["azure.tls.groupFullOffer"] = "X25519MLKEM768",
                ["azure.tls.pqGroupSupported"] = "yes",
            },
            asset.Properties);
    }

    [Fact]
    public void When_the_full_offer_gets_an_alert_the_hybrid_only_probe_gives_the_answer()
    {
        var asset = Create(Retry(TlsGroups.X25519MlKem768), Alert(40)).Asset!;

        Assert.Equal("X25519MLKEM768", Assert.Single(asset.Algorithms).Algorithm.Name);
        Assert.Equal("alert:40", asset.Properties["azure.tls.resultFullOffer"]);
    }

    [Fact]
    public void A_hybrid_group_in_the_full_offer_makes_the_group_supported_even_when_the_hybrid_only_probe_got_no_reply()
    {
        var asset = Create(TlsProbeResult.Of(TlsProbeKind.Closed), Retry(TlsGroups.X25519MlKem768)).Asset!;

        Assert.Equal("yes", asset.Properties["azure.tls.pqGroupSupported"]);
        Assert.Equal("closed", asset.Properties["azure.tls.resultPqOnlyOffer"]);
    }

    [Theory]
    [InlineData(40, "no")]
    [InlineData(47, "no")]
    [InlineData(71, "no")]
    [InlineData(70, "unknown")]
    [InlineData(80, "unknown")]
    public void Only_an_alert_that_says_there_is_no_group_in_common_makes_the_group_not_supported(int alert, string expected)
    {
        var asset = Create(Alert((byte)alert), Retry(TlsGroups.X25519)).Asset!;

        Assert.Equal(expected, asset.Properties["azure.tls.pqGroupSupported"]);
    }

    [Theory]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    public void A_probe_that_got_no_usable_reply_does_not_say_the_group_is_not_supported(int kind)
    {
        var asset = Create(TlsProbeResult.Of((TlsProbeKind)kind), Retry(TlsGroups.X25519)).Asset!;

        Assert.Equal("unknown", asset.Properties["azure.tls.pqGroupSupported"]);
    }

    [Fact]
    public void A_tls_12_hello_in_reply_to_the_hybrid_only_offer_does_not_say_the_group_is_not_supported()
    {
        var asset = Create(Tls12(TlsKeyExchange.Ecdhe), Tls12(TlsKeyExchange.Ecdhe)).Asset!;

        Assert.Equal("unknown", asset.Properties["azure.tls.pqGroupSupported"]);
    }

    [Theory]
    [InlineData(6, "TlsTimeout", SkipReason.Unreachable)]
    [InlineData(7, "TlsConnectionRefused", SkipReason.Unreachable)]
    [InlineData(8, "TlsNameNotResolved", SkipReason.Unreachable)]
    [InlineData(9, "TlsUnreachable", SkipReason.Unreachable)]
    [InlineData(10, "TlsAddressNotAllowed", SkipReason.Unsupported)]
    public void A_host_that_cannot_be_reached_is_skipped_with_a_code_and_is_not_a_finding(int kind, string code, SkipReason reason)
    {
        var outcome = Create(TlsProbeResult.Of((TlsProbeKind)kind), null);

        Assert.Null(outcome.Asset);
        Assert.Equal((code, reason), (outcome.ErrorCode, outcome.Reason));
    }

    [Theory]
    [InlineData(4, "TlsConnectionClosed")]
    [InlineData(5, "TlsUnreadableReply")]
    public void A_host_that_says_nothing_about_its_key_exchange_is_skipped_and_not_called_safe(int kind, string code)
    {
        var outcome = Create(TlsProbeResult.Of((TlsProbeKind)kind), TlsProbeResult.Of((TlsProbeKind)kind));

        Assert.Null(outcome.Asset);
        Assert.Equal(code, outcome.ErrorCode);
    }

    [Fact]
    public void A_host_that_answers_both_probes_with_an_alert_is_skipped_with_the_alert_and_a_retry_without_a_group_names_that()
    {
        Assert.Equal("TlsAlert71", Create(Alert(71), Alert(71)).ErrorCode);
        Assert.Equal("TlsNoGroup", Create(TlsProbeResult.Of(TlsProbeKind.Closed), new TlsProbeResult { Kind = TlsProbeKind.HelloRetryRequest, Version = 0x0304 }).ErrorCode);
    }
}

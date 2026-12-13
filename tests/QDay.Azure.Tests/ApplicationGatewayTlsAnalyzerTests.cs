// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Text.Json;

using QDay.Azure.Internal;
using QDay.Core.Algorithms;
using QDay.Core.Model;
using QDay.Core.Scanning;
using QDay.Core.Scoring;

namespace QDay.Azure.Tests;

public class ApplicationGatewayTlsAnalyzerTests
{
    private const string ProviderName = "test-provider";
    private const string Subscription = "00000000-0000-0000-0000-00000000000a";
    private const string ScopeId = "/subscriptions/" + Subscription;
    private const string Predefined = "{\"policyType\":\"Predefined\",\"policyName\":\"";

    private static string GatewayId(string name) => ScopeId + "/resourceGroups/example-group/providers/Microsoft.Network/applicationGateways/" + name;

    private static string Listener(string name, string protocol = "Https", string? profile = null) =>
        "{\"name\":\"" + name + "\",\"properties\":{\"protocol\":\"" + protocol + "\""
        + (profile is null ? string.Empty : ",\"sslProfile\":{\"id\":\"" + GatewayId("gw") + "/sslProfiles/" + profile + "\"}")
        + "}}";

    private static string Profile(string name, string? sslPolicy) =>
        "{\"name\":\"" + name + "\",\"properties\":{" + (sslPolicy is null ? "\"clientAuthConfiguration\":{\"verifyClientAuthMode\":\"Passthrough\"}" : "\"sslPolicy\":" + sslPolicy) + "}}";

    private static string Policy(string name) => Predefined + name + "\"}";

    private static ApplicationGatewayRecord Gateway(string listeners, string? sslPolicy = null, string? defaultPolicy = "AppGwSslPolicy20220101", string profiles = "", string name = "gw", string? skuTier = null)
    {
        var json = "{\"id\":\"" + GatewayId(name) + "\",\"location\":\"westus\",\"subscriptionId\":\"" + Subscription + "\""
            + (skuTier is null ? string.Empty : ",\"skuTier\":\"" + skuTier + "\"")
            + (sslPolicy is null ? string.Empty : ",\"sslPolicy\":" + sslPolicy)
            + (defaultPolicy is null ? string.Empty : ",\"defaultPredefinedSslPolicy\":\"" + defaultPolicy + "\"")
            + ",\"sslProfiles\":[" + profiles + "],\"httpListeners\":[" + listeners + "]}";
        using var document = JsonDocument.Parse(json);
        Assert.True(ApplicationGatewayRecord.TryRead(document.RootElement, out var record));
        return record;
    }

    private static async Task<AnalyzerContext> RunAsync(params ApplicationGatewayRecord[] gateways) => await RunAsync(false, gateways);

    private static async Task<AnalyzerContext> RunAsync(bool truncated, params ApplicationGatewayRecord[] gateways)
    {
        var analyzer = new ApplicationGatewayTlsAnalyzer(ProviderName, (_, _, _) => Task.FromResult(new ApplicationGatewayDiscovery { Gateways = gateways, Truncated = truncated }), []);
        var context = new AnalyzerContext(new ScanScope { ProviderName = ProviderName, Kind = "subscription", Id = ScopeId });
        await analyzer.AnalyzeAsync(context, TestContext.Current.CancellationToken);
        return context;
    }

    private static async Task<CryptoAsset> OneAsync(ApplicationGatewayRecord gateway)
    {
        var context = await RunAsync(gateway);
        Assert.Empty(context.Skipped);
        return Assert.Single(context.Assets);
    }

    // The listener has one use, the weakest key exchange; the property has every key exchange the policy allows.
    private static (string Weakest, string All) KeyExchanges(CryptoAsset asset) => (Assert.Single(asset.Algorithms).Algorithm.Name, asset.Properties["azure.applicationGateway.tls.keyExchanges"]);

    [Fact]
    public void The_descriptor_names_the_analyzer_its_resource_type_and_its_scope()
    {
        var descriptor = new ApplicationGatewayTlsAnalyzer(ProviderName, (_, _, _) => Task.FromResult(new ApplicationGatewayDiscovery { Gateways = [], Truncated = false }), []).Descriptor;

        Assert.Equal("azure.applicationgateway.tls", descriptor.Id);
        Assert.Equal(["Microsoft.Network/applicationGateways/httpListeners"], descriptor.ResourceTypes);
        Assert.Equal(["subscription"], descriptor.ScopeKinds);
    }

    [Theory]
    [InlineData("AppGwSslPolicy20150501", "1.0", "no", "ECDHE,DHE,RSA", "RSA")]
    [InlineData("AppGwSslPolicy20170401", "1.1", "no", "ECDHE,RSA", "RSA")]
    [InlineData("AppGwSslPolicy20170401S", "1.2", "no", "ECDHE,RSA", "RSA")]
    [InlineData("AppGwSslPolicy20220101", "1.2", "yes", "ECDHE", "ECDHE")]
    [InlineData("AppGwSslPolicy20220101S", "1.2", "yes", "ECDHE", "ECDHE")]
    public async Task A_predefined_policy_gives_the_minimum_version_the_tls_13_answer_and_the_key_exchanges_of_its_cipher_suites(string policy, string minVersion, string tls13, string keyExchanges, string weakest)
    {
        var asset = await OneAsync(Gateway(Listener("https-one"), Policy(policy)));

        Assert.Equal(CryptoAssetKind.Protocol, asset.Kind);
        Assert.Equal((weakest, keyExchanges), KeyExchanges(asset));
        Assert.Equal(AlgorithmRole.KeyExchange, Assert.Single(asset.Algorithms).Role);
        Assert.Equal(
            ("Predefined", policy, minVersion, tls13, "gateway", GatewayId("gw")),
            (asset.Properties["azure.applicationGateway.tls.policyType"], asset.Properties["azure.applicationGateway.tls.policyName"], asset.Properties["azure.applicationGateway.tls.minVersion"], asset.Properties["azure.applicationGateway.tls.tls13"], asset.Properties["azure.applicationGateway.tls.policySource"], asset.Properties["azure.applicationGateway.id"]));
        Assert.Equal("https-one", asset.Properties["azure.applicationGateway.listener"]);
        Assert.Equal("gw/https-one", asset.Name);
    }

    [Fact]
    public async Task A_custom_policy_takes_its_key_exchanges_from_its_cipher_suites_and_cannot_negotiate_tls_13()
    {
        var policy = "{\"policyType\":\"Custom\",\"minProtocolVersion\":\"TLSv1_1\",\"cipherSuites\":[\"TLS_RSA_WITH_AES_128_CBC_SHA\",\"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384\",\"TLS_DHE_DSS_WITH_AES_128_CBC_SHA\"]}";

        var asset = await OneAsync(Gateway(Listener("a"), policy));

        Assert.Equal(("RSA", "ECDHE,DHE,RSA"), KeyExchanges(asset));
        Assert.Equal(("Custom", "1.1", "no"), (asset.Properties["azure.applicationGateway.tls.policyType"], asset.Properties["azure.applicationGateway.tls.minVersion"], asset.Properties["azure.applicationGateway.tls.tls13"]));
        Assert.False(asset.Properties.ContainsKey("azure.applicationGateway.tls.policyName"));
    }

    [Fact]
    public async Task A_customv2_policy_always_has_ecdhe_for_tls_13_and_keeps_the_older_key_exchanges_only_when_tls_12_is_allowed()
    {
        var tls12 = "{\"policyType\":\"CustomV2\",\"minProtocolVersion\":\"TLSv1_2\",\"cipherSuites\":[\"TLS_RSA_WITH_AES_256_GCM_SHA384\"]}";
        var tls13 = "{\"policyType\":\"CustomV2\",\"minProtocolVersion\":\"TLSv1_3\",\"cipherSuites\":[\"TLS_RSA_WITH_AES_256_GCM_SHA384\"]}";

        var allowsTls12 = await OneAsync(Gateway(Listener("a"), tls12));
        var onlyTls13 = await OneAsync(Gateway(Listener("a"), tls13));

        Assert.Equal(("RSA", "ECDHE,RSA"), KeyExchanges(allowsTls12));
        Assert.Equal(("ECDHE", "ECDHE"), KeyExchanges(onlyTls13));
        Assert.Equal(("CustomV2", "yes"), (allowsTls12.Properties["azure.applicationGateway.tls.policyType"], allowsTls12.Properties["azure.applicationGateway.tls.tls13"]));
        Assert.Equal("1.3", onlyTls13.Properties["azure.applicationGateway.tls.minVersion"]);
    }

    [Fact]
    public async Task A_profile_with_a_policy_overrides_the_policy_of_the_gateway_and_a_profile_without_one_does_not()
    {
        var gateway = Gateway(
            Listener("with-policy", profile: "STRICT") + "," + Listener("client-auth-only", profile: "mtls") + "," + Listener("plain"),
            Policy("AppGwSslPolicy20170401S"),
            profiles: Profile("strict", Policy("AppGwSslPolicy20220101S")) + "," + Profile("mtls", null));

        var context = await RunAsync(gateway);

        Assert.Empty(context.Skipped);
        var byListener = context.Assets.ToDictionary(asset => asset.Properties["azure.applicationGateway.listener"]);
        Assert.Equal(("profile", "AppGwSslPolicy20220101S", "STRICT"), (byListener["with-policy"].Properties["azure.applicationGateway.tls.policySource"], byListener["with-policy"].Properties["azure.applicationGateway.tls.policyName"], byListener["with-policy"].Properties["azure.applicationGateway.tls.sslProfile"]));
        Assert.Equal(("gateway", "AppGwSslPolicy20170401S", "mtls"), (byListener["client-auth-only"].Properties["azure.applicationGateway.tls.policySource"], byListener["client-auth-only"].Properties["azure.applicationGateway.tls.policyName"], byListener["client-auth-only"].Properties["azure.applicationGateway.tls.sslProfile"]));
        Assert.Equal("gateway", byListener["plain"].Properties["azure.applicationGateway.tls.policySource"]);
        Assert.False(byListener["plain"].Properties.ContainsKey("azure.applicationGateway.tls.sslProfile"));
    }

    [Fact]
    public async Task A_gateway_without_a_policy_uses_the_default_policy_it_reports()
    {
        var asset = await OneAsync(Gateway(Listener("a"), sslPolicy: "{}", defaultPolicy: "AppGwSslPolicy20220101"));

        Assert.Equal(("default", "AppGwSslPolicy20220101", "1.2", "yes"), (asset.Properties["azure.applicationGateway.tls.policySource"], asset.Properties["azure.applicationGateway.tls.policyName"], asset.Properties["azure.applicationGateway.tls.minVersion"], asset.Properties["azure.applicationGateway.tls.tls13"]));
        Assert.Equal(("ECDHE", "ECDHE"), KeyExchanges(asset));
    }

    [Fact]
    public async Task A_gateway_of_a_v2_tier_never_uses_dhe_and_one_of_the_v1_tiers_may()
    {
        var policy = Policy("AppGwSslPolicy20150501");

        var v2 = await OneAsync(Gateway(Listener("a"), policy, skuTier: "WAF_v2"));
        var basic = await OneAsync(Gateway(Listener("a"), policy, skuTier: "Basic"));
        var v1 = await OneAsync(Gateway(Listener("a"), policy, skuTier: "Standard"));
        var onlyDhe = await RunAsync(Gateway(Listener("a"), "{\"policyType\":\"Custom\",\"minProtocolVersion\":\"TLSv1_2\",\"cipherSuites\":[\"TLS_DHE_RSA_WITH_AES_256_GCM_SHA384\"]}", skuTier: "Standard_v2"));

        Assert.Equal(("RSA", "ECDHE,RSA"), KeyExchanges(v2));
        Assert.Equal(("RSA", "ECDHE,RSA"), KeyExchanges(basic));
        Assert.Equal(("RSA", "ECDHE,DHE,RSA"), KeyExchanges(v1));
        Assert.Equal("UnreadablePolicy", Assert.Single(onlyDhe.Skipped).ErrorCode);
    }

    [Fact]
    public async Task Only_https_listeners_are_reported_and_each_one_counts_as_examined()
    {
        var context = await RunAsync(Gateway(Listener("web", "Http") + "," + Listener("secure") + "," + Listener("other", "Tcp")));

        Assert.Equal([GatewayId("gw") + "/httpListeners/secure"], context.Assets.Select(asset => asset.Id));
        Assert.Empty(context.Skipped);
        Assert.Equal(1, context.ResourcesExamined);
    }

    [Theory]
    [InlineData("{\"policyType\":\"Predefined\",\"policyName\":\"AppGwSslPolicy20990101\"}", "UnknownPredefinedPolicy")]
    [InlineData("{\"policyType\":\"Predefined\"}", "UnreadablePolicy")]
    [InlineData("{\"policyType\":\"Quantum\"}", "UnknownPolicyType")]
    [InlineData("{\"policyType\":\"Custom\",\"minProtocolVersion\":\"TLSv1_2\",\"cipherSuites\":[\"TLS_FOO_WITH_AES_128_GCM_SHA256\"]}", "UnknownCipherSuite")]
    [InlineData("{\"policyType\":\"Custom\",\"cipherSuites\":[\"TLS_RSA_WITH_AES_128_CBC_SHA\"]}", "UnreadablePolicy")]
    [InlineData("{\"disabledSslProtocols\":[\"TLSv1_0\"]}", "UnsupportedPolicy")]
    public async Task A_policy_that_cannot_be_told_is_skipped_with_a_code_and_never_guessed(string policy, string code)
    {
        var context = await RunAsync(Gateway(Listener("a"), policy));

        Assert.Empty(context.Assets);
        Assert.Equal(
            new SkippedResource { ProviderName = ProviderName, ResourceId = GatewayId("gw") + "/httpListeners/a", ResourceType = "Microsoft.Network/applicationGateways/httpListeners", Reason = SkipReason.Unsupported, ErrorCode = code },
            Assert.Single(context.Skipped));
    }

    [Fact]
    public async Task A_listener_without_a_policy_to_use_is_skipped_when_the_profile_is_unknown_or_the_gateway_reports_no_default()
    {
        var context = await RunAsync(
            Gateway(Listener("lost", profile: "gone"), Policy("AppGwSslPolicy20220101"), name: "gw"),
            Gateway(Listener("bare"), defaultPolicy: null, name: "gw-two"));

        Assert.Empty(context.Assets);
        Assert.Equal(
            [(GatewayId("gw") + "/httpListeners/lost", "UnknownSslProfile"), (GatewayId("gw-two") + "/httpListeners/bare", "DefaultPolicyNotReported")],
            context.Skipped.Select(skipped => (skipped.ResourceId, skipped.ErrorCode)));
    }

    [Fact]
    public async Task Listeners_are_reported_in_name_order_and_a_name_that_repeats_in_any_casing_is_skipped_whatever_the_order_of_the_rows()
    {
        var policy = Policy("AppGwSslPolicy20220101");

        var forwards = await RunAsync(Gateway(Listener("b") + "," + Listener("a") + "," + Listener("A"), policy));
        var backwards = await RunAsync(Gateway(Listener("A") + "," + Listener("a") + "," + Listener("b"), policy));

        foreach (var context in new[] { forwards, backwards })
        {
            Assert.Equal([GatewayId("gw") + "/httpListeners/A", GatewayId("gw") + "/httpListeners/b"], context.Assets.Select(asset => asset.Id));
            var skipped = Assert.Single(context.Skipped);
            Assert.Equal((GatewayId("gw") + "/httpListeners/a", "DuplicateListenerName"), (skipped.ResourceId, skipped.ErrorCode));
        }
    }

    [Fact]
    public async Task A_listener_with_a_name_that_is_not_valid_is_skipped_under_its_position_and_its_name_is_not_used()
    {
        var context = await RunAsync(Gateway(Listener("ok") + "," + Listener("bad name")));

        Assert.Equal([GatewayId("gw") + "/httpListeners/ok"], context.Assets.Select(asset => asset.Id));
        var skipped = Assert.Single(context.Skipped);
        Assert.Equal((GatewayId("gw") + "/httpListeners[1]", "InvalidListenerName"), (skipped.ResourceId, skipped.ErrorCode));
    }

    [Fact]
    public async Task A_result_that_may_be_incomplete_is_reported_by_the_certificate_analyzer_only_so_that_it_is_counted_once()
    {
        var context = await RunAsync(true, Gateway(Listener("a"), Policy("AppGwSslPolicy20220101")));

        Assert.Single(context.Assets);
        Assert.Empty(context.Skipped);
    }

    [Fact]
    public async Task The_key_exchange_is_vulnerable_and_leads_to_a_confidentiality_finding_and_the_post_quantum_key_establishment_milestone()
    {
        var asset = await OneAsync(Gateway(Listener("a"), Policy("AppGwSslPolicy20220101")));

        var finding = Assert.Single(new FindingEvaluator().Evaluate(asset));

        Assert.False(asset.IsQuantumSafe);
        Assert.Equal(("QDAY2001", ExposureType.Confidentiality, Remediability.ProviderControlled, 70, FindingPriority.High), (finding.RuleId, finding.Exposure, finding.Remediability, finding.Score, finding.Priority));
        Assert.Contains(asset.Milestones, milestone => milestone.Id == "EO-14412-KEY-ESTABLISHMENT-2030");
        Assert.StartsWith("none documented as of ", asset.Properties[ApplicationGatewayTlsReader.PostQuantumProperty], StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_certificate_analyzer_reports_the_same_certificates_whatever_the_tls_settings_of_the_gateway_say()
    {
        var bundle = PublicCertBundles.Of(PublicCertBundles.Rsa());
        var certificates = "\"sslCertificates\":[{\"name\":\"cert\",\"properties\":{\"publicCertData\":\"" + bundle + "\"}}]";
        var plain = "{\"id\":\"" + GatewayId("gw") + "\",\"subscriptionId\":\"" + Subscription + "\"," + certificates + "}";
        var withTls = "{\"id\":\"" + GatewayId("gw") + "\",\"subscriptionId\":\"" + Subscription + "\"," + certificates
            + ",\"sslPolicy\":" + Policy("AppGwSslPolicy20220101") + ",\"httpListeners\":[" + Listener("a") + "]}";

        var before = await CertificatesAsync(plain);
        var after = await CertificatesAsync(withTls);

        Assert.Equal(before.Assets.Select(Describe), after.Assets.Select(Describe));
        Assert.Equal(CryptoAssetKind.Certificate, Assert.Single(after.Assets).Kind);
        Assert.Empty(after.Skipped);

        static (string, CryptoAssetKind, string?, QuantumSafety) Describe(CryptoAsset asset) => (asset.Id, asset.Kind, asset.Certificate?.Sha256Thumbprint, asset.Safety);

        static async Task<AnalyzerContext> CertificatesAsync(string json)
        {
            using var document = JsonDocument.Parse(json);
            Assert.True(ApplicationGatewayRecord.TryRead(document.RootElement, out var record));
            var analyzer = new ApplicationGatewayCertificateAnalyzer(
                ProviderName,
                ResolvedEnvironment.Public,
                (_, _, _) => Task.FromResult(new ApplicationGatewayDiscovery { Gateways = [record], Truncated = false }),
                (_, _, _) => throw new InvalidOperationException("No vault is read in this test."),
                []);
            var context = new AnalyzerContext(new ScanScope { ProviderName = ProviderName, Kind = "subscription", Id = ScopeId });
            await analyzer.AnalyzeAsync(context, TestContext.Current.CancellationToken);
            return context;
        }
    }
}

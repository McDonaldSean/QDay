// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using QDay.Azure.Internal;
using QDay.Core.Model;
using QDay.Core.Scanning;

namespace QDay.Azure.Tests;

public class ApplicationGatewayCertificateAnalyzerTests
{
    private const string ProviderName = "test-provider";
    private const string Subscription = "00000000-0000-0000-0000-00000000000a";
    private const string ScopeId = "/subscriptions/" + Subscription;
    private const string GatewayType = "Microsoft.Network/applicationGateways";

    private static readonly byte[] RsaCertificate = PublicCertBundles.Rsa();

    private static ScanScope Scope(string kind = "subscription", string id = ScopeId) => new() { ProviderName = ProviderName, Kind = kind, Id = id, AccountId = "00000000-0000-0000-0000-000000000002" };

    private static string GatewayId(string name) => ScopeId + "/resourceGroups/example-group/providers/Microsoft.Network/applicationGateways/" + name;

    private static ApplicationGatewayRecord Gateway(string name, params ApplicationGatewayCertificateRecord[] certificates) => new()
    {
        Id = GatewayId(name),
        Name = name,
        Location = "westus",
        SubscriptionId = Subscription,
        Certificates = certificates,
    };

    private static ApplicationGatewayCertificateRecord Listener(string name) => new() { Name = name, PublicCertData = PublicCertBundles.Of(RsaCertificate) };

    private static ApplicationGatewayCertificateAnalyzer Analyzer(Func<Task<ApplicationGatewayDiscovery>> discover, IReadOnlyList<PermissionRequirement>? permissions = null, GatewayVaultCertificates? vault = null) =>
        new(
            ProviderName,
            ResolvedEnvironment.Public,
            (_, _, _) => discover(),
            (_, reference, token) => vault is null ? throw new InvalidOperationException("No vault is read in this test.") : vault.GetAsync(reference, token),
            permissions ?? []);

    private static ApplicationGatewayCertificateAnalyzer Analyzer(bool truncated, params ApplicationGatewayRecord[] gateways) =>
        Analyzer(() => Task.FromResult(new ApplicationGatewayDiscovery { Gateways = gateways, Truncated = truncated }));

    private static ApplicationGatewayCertificateAnalyzer AnalyzerWithVault(FakeVaultCertificateClient client, params ApplicationGatewayRecord[] gateways) =>
        Analyzer(() => Task.FromResult(new ApplicationGatewayDiscovery { Gateways = gateways, Truncated = false }), null, new GatewayVaultCertificates(_ => client));

    private static ApplicationGatewayCertificateRecord FromVault(string name, string certificate) =>
        new() { Name = name, HasKeyVaultSecret = true, KeyVaultSecretId = "https://kv-example.vault.azure.net/secrets/" + certificate };

    private static async Task<AnalyzerContext> RunAsync(ApplicationGatewayCertificateAnalyzer analyzer, ScanScope? scope = null)
    {
        var context = new AnalyzerContext(scope ?? Scope());
        await analyzer.AnalyzeAsync(context, TestContext.Current.CancellationToken);
        return context;
    }

    [Fact]
    public void The_descriptor_names_the_analyzer_its_resource_type_its_scope_and_its_permissions()
    {
        PermissionRequirement permission = new()
        {
            ProviderId = "azure",
            AnalyzerId = ApplicationGatewayCertificateAnalyzer.Id,
            Action = "Microsoft.Network/applicationGateways/read",
            Plane = PermissionPlane.Management,
            Scope = "each subscription in scope",
            SuggestedRole = "Reader",
        };

        var descriptor = Analyzer(truncated: false).Descriptor;
        var withPermission = Analyzer(() => Task.FromResult(new ApplicationGatewayDiscovery { Gateways = [], Truncated = false }), [permission]).Descriptor;

        Assert.Equal("azure.applicationgateway.certificates", descriptor.Id);
        Assert.Equal("Application Gateway certificates", descriptor.DisplayName);
        Assert.Equal(["Microsoft.Network/applicationGateways/sslCertificates"], descriptor.ResourceTypes);
        Assert.Equal(["subscription"], descriptor.ScopeKinds);
        Assert.Equal([permission], withPermission.Permissions);
    }

    [Fact]
    public async Task The_certificates_of_every_gateway_are_reported_and_each_gateway_counts_as_examined()
    {
        var analyzer = Analyzer(false, Gateway("gw-one", Listener("a"), Listener("b")), Gateway("gw-empty"));

        var context = await RunAsync(analyzer);

        Assert.Equal([GatewayId("gw-one") + "/sslCertificates/a", GatewayId("gw-one") + "/sslCertificates/b"], context.Assets.Select(asset => asset.Id));
        Assert.Empty(context.Skipped);
        Assert.Equal(2, context.ResourcesExamined);
        Assert.All(context.Assets, asset => Assert.Equal(ScopeId, asset.Location.ScopeId));
    }

    [Fact]
    public async Task The_report_is_in_the_order_of_the_gateway_ids_whatever_the_order_of_the_rows()
    {
        var rows = new[]
        {
            Gateway("gw-b", Listener("x")),
            Gateway("gw-c", new ApplicationGatewayCertificateRecord { Name = "held" }),
            Gateway("gw-a", Listener("x"), Listener("y")),
        };

        var forwards = await RunAsync(Analyzer(false, rows));
        var backwards = await RunAsync(Analyzer(false, [.. rows.Reverse()]));

        string[] assets = [GatewayId("gw-a") + "/sslCertificates/x", GatewayId("gw-a") + "/sslCertificates/y", GatewayId("gw-b") + "/sslCertificates/x"];
        Assert.Equal(assets, forwards.Assets.Select(asset => asset.Id));
        Assert.Equal(assets, backwards.Assets.Select(asset => asset.Id));
        Assert.Equal(forwards.Skipped, backwards.Skipped);
        Assert.Equal(GatewayId("gw-c") + "/sslCertificates/held", Assert.Single(forwards.Skipped).ResourceId);
    }

    [Fact]
    public async Task An_entry_with_nothing_to_read_is_skipped_and_the_scope_is_not_otherwise_affected()
    {
        var analyzer = Analyzer(false, Gateway("gw-one", new ApplicationGatewayCertificateRecord { Name = "held" }, Listener("plain")));

        var context = await RunAsync(analyzer);

        Assert.Single(context.Assets);
        Assert.Equal(
            new SkippedResource
            {
                ProviderName = ProviderName,
                ResourceId = GatewayId("gw-one") + "/sslCertificates/held",
                ResourceType = "Microsoft.Network/applicationGateways/sslCertificates",
                Reason = SkipReason.Unsupported,
                ErrorCode = "NoCertificateContent",
            },
            Assert.Single(context.Skipped));
    }

    [Fact]
    public async Task A_result_that_may_be_incomplete_is_reported_as_truncated_and_the_rows_that_came_are_read()
    {
        var context = await RunAsync(Analyzer(true, Gateway("gw-one", Listener("a"))));

        Assert.Single(context.Assets);
        Assert.Equal(
            new SkippedResource { ProviderName = ProviderName, ResourceId = ScopeId, ResourceType = GatewayType, Reason = SkipReason.Error, ErrorCode = "ResultTruncated" },
            Assert.Single(context.Skipped));
    }

    [Fact]
    public async Task A_discovery_that_fails_skips_the_scope_with_the_reason_and_code_of_the_failure()
    {
        var analyzer = Analyzer(() => Task.FromException<ApplicationGatewayDiscovery>(KeyVaultTestData.Failure(403, "AuthorizationFailed")));

        var context = await RunAsync(analyzer);

        Assert.Empty(context.Assets);
        Assert.Equal(0, context.ResourcesExamined);
        Assert.Equal(
            new SkippedResource { ProviderName = ProviderName, ResourceId = ScopeId, ResourceType = GatewayType, Reason = SkipReason.Forbidden, ErrorCode = "AuthorizationFailed" },
            Assert.Single(context.Skipped));
    }

    [Fact]
    public async Task A_caller_that_cancelled_gets_the_cancellation_and_not_a_skipped_scope()
    {
        using var source = new CancellationTokenSource();
        var analyzer = Analyzer(() =>
        {
            source.Cancel();
            return Task.FromException<ApplicationGatewayDiscovery>(KeyVaultTestData.Failure(500));
        });
        var context = new AnalyzerContext(Scope());

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => analyzer.AnalyzeAsync(context, source.Token));

        Assert.Empty(context.Skipped);
    }

    [Fact]
    public async Task An_analysis_that_throws_part_of_the_way_reports_nothing_for_the_scope()
    {
        using var source = new CancellationTokenSource();

        // The first gateway logs a skipped entry, and the logger cancels: the second gateway is never read.
        var analyzer = Analyzer(true, Gateway("gw-a", Listener("a"), new ApplicationGatewayCertificateRecord { Name = "held" }), Gateway("gw-b", Listener("b")));
        var context = new AnalyzerContext(Scope(), new CancellingLogger(source));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => analyzer.AnalyzeAsync(context, source.Token));

        Assert.Empty(context.Assets);
        Assert.Empty(context.Skipped);
        Assert.Equal(0, context.ResourcesExamined);
    }

    [Fact]
    public async Task Two_gateways_that_use_the_same_vault_certificate_cause_one_request_and_both_report_it()
    {
        var client = new FakeVaultCertificateClient(new() { ["shared"] = RsaCertificate });

        var context = await RunAsync(AnalyzerWithVault(client, Gateway("gw-a", FromVault("l1", "shared")), Gateway("gw-b", FromVault("l2", "shared"))));

        Assert.Equal(["shared"], client.Requested);
        Assert.Equal([GatewayId("gw-a") + "/sslCertificates/l1", GatewayId("gw-b") + "/sslCertificates/l2"], context.Assets.Select(asset => asset.Id));
        Assert.Empty(context.Skipped);
    }

    [Fact]
    public async Task A_vault_that_refuses_the_caller_skips_that_listener_certificate_only()
    {
        var client = new FakeVaultCertificateClient(new() { ["good"] = RsaCertificate }, new() { ["locked"] = KeyVaultTestData.Failure(403, "ForbiddenByRbac") });

        var context = await RunAsync(AnalyzerWithVault(client, Gateway("gw-a", FromVault("a", "good"), FromVault("b", "locked"), Listener("c"))));

        Assert.Equal([GatewayId("gw-a") + "/sslCertificates/a", GatewayId("gw-a") + "/sslCertificates/c"], context.Assets.Select(asset => asset.Id));
        Assert.Equal(
            new SkippedResource { ProviderName = ProviderName, ResourceId = GatewayId("gw-a") + "/sslCertificates/b", ResourceType = "Microsoft.Network/applicationGateways/sslCertificates", Reason = SkipReason.Forbidden, ErrorCode = "ForbiddenByRbac" },
            Assert.Single(context.Skipped));
    }

    [Fact]
    public async Task A_refusal_of_the_guard_while_a_vault_is_read_is_thrown_and_nothing_is_reported()
    {
        var client = new FakeVaultCertificateClient(new() { ["good"] = RsaCertificate }, new() { ["refused"] = new ReadOnlyGuardException("refused") });
        var analyzer = AnalyzerWithVault(client, Gateway("gw-a", FromVault("a", "good"), FromVault("b", "refused")));
        var context = new AnalyzerContext(Scope());

        await Assert.ThrowsAsync<ReadOnlyGuardException>(() => analyzer.AnalyzeAsync(context, TestContext.Current.CancellationToken));

        Assert.Empty(context.Assets);
        Assert.Empty(context.Skipped);
    }

    [Fact]
    public async Task A_bug_in_the_discovery_is_not_taken_for_a_failure_of_the_service()
    {
        var analyzer = Analyzer(() => Task.FromException<ApplicationGatewayDiscovery>(new InvalidOperationException("a bug")));

        await Assert.ThrowsAsync<InvalidOperationException>(() => RunAsync(analyzer));
    }

    [Theory]
    [InlineData("vault", "https://example-vault.vault.azure.net")]
    [InlineData("subscription", "not-a-subscription")]
    [InlineData("subscription", "/subscriptions/not-a-guid")]
    public async Task A_scope_that_is_not_a_subscription_of_the_provider_is_refused(string kind, string id)
    {
        var analyzer = Analyzer(false);

        await Assert.ThrowsAsync<ArgumentException>(() => RunAsync(analyzer, Scope(kind, id)));
    }

    private sealed class CancellingLogger(CancellationTokenSource source) : Microsoft.Extensions.Logging.ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => true;

        public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, Microsoft.Extensions.Logging.EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) => source.Cancel();
    }
}

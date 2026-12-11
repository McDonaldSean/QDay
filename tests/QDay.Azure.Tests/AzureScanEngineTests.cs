// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net;

using Microsoft.Extensions.Logging;

using QDay.Azure.Internal;
using QDay.Core.Model;
using QDay.Core.Scanning;

using static QDay.Azure.Tests.EngineTestHelpers;

namespace QDay.Azure.Tests;

/// <summary>
/// Section 13.2, Part B2: the provider driven by the real <see cref="ScanEngine"/> over the recorded fixtures: a full scan of the fixture subscription, direct vault
/// targets, a vault that is both, discovery that is refused, rows without a vault URI, a hostile service, the proof that nothing but reads was sent, and cancellation.
/// </summary>
public class AzureScanEngineTests
{
    private static readonly (string Name, SkipReason Reason, string Code)[] Refusals =
    [
        ("kv-qday-rbac", SkipReason.Forbidden, "ForbiddenByRbac"),
        ("kv-qday-policy", SkipReason.Forbidden, "AccessDenied"),
        ("kv-qday-firewall", SkipReason.NetworkDenied, "ForbiddenByFirewall"),
        ("kv-qday-private", SkipReason.NetworkDenied, "ForbiddenByConnection"),
    ];

    private static string ArmIdOf(string vaultName) => FixtureJson.Rows("graph-vaults-all").EnumerateArray()
        .Single(row => row.GetProperty("name").GetString() == vaultName).GetProperty("id").GetString()!;

    private static bool IsMainList(RecordedRequest request) => CertificateFixtures.IsListOf(request, CertificateFixtures.MainHost);

    private static CryptoAsset[] CertificatesOf(ScanResult result) => [.. result.Assets.Where(asset => asset.Kind == CryptoAssetKind.Certificate)];

    private static CryptoAsset[] KeysOf(ScanResult result) => [.. result.Assets.Where(asset => asset.Kind == CryptoAssetKind.Key)];

    [Fact]
    public async Task A_full_scan_of_the_fixture_subscription_reads_the_main_vault_and_skips_the_four_that_refuse()
    {
        using var harness = new AzureTestHarness();
        var provider = harness.CreateProvider();

        var result = await harness.RunAsync(provider, cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(ScanStatus.Partial, result.Status);
        Assert.Empty(result.UnresolvedTargets);
        // The twelve certificates and the seven standalone keys; the twelve keys of the certificates are not reported.
        Assert.Equal(19, result.Assets.Count);
        Assert.Equal(CertificateFixtures.MainNames().Order(StringComparer.Ordinal), CertificatesOf(result).Select(asset => asset.Name).Order(StringComparer.Ordinal));
        Assert.Equal(KeyFixtures.StandaloneNames().Order(StringComparer.Ordinal), KeysOf(result).Select(asset => asset.Name).Order(StringComparer.Ordinal));
        Assert.All(result.Assets, asset => Assert.Equal("/subscriptions/" + Subscription, asset.Location.ScopeId));

        // Every asset has at least one finding.
        Assert.Equal(result.Assets.Select(asset => asset.Id).Order(StringComparer.Ordinal), result.Findings.Select(finding => finding.AssetId).Distinct().Order(StringComparer.Ordinal));

        // One scope (the subscription), two analyzers, in the order of the provider: each examined one vault and skipped four.
        Assert.Equal(2, result.Scopes.Count);
        var certificates = result.Scopes[0];
        var keys = result.Scopes[1];
        Assert.Equal(("subscription", "/subscriptions/" + Subscription, "azure.keyvault.certificates", ScopeStatus.Partial), (certificates.Scope.Kind, certificates.Scope.Id, certificates.AnalyzerId, certificates.Status));
        Assert.Equal((1, 4, 12), (certificates.ResourcesExamined, certificates.ResourcesSkipped, certificates.AssetsFound));
        Assert.Equal(("subscription", "/subscriptions/" + Subscription, "azure.keyvault.keys", ScopeStatus.Partial), (keys.Scope.Kind, keys.Scope.Id, keys.AnalyzerId, keys.Status));
        Assert.Equal((1, 4, 7), (keys.ResourcesExamined, keys.ResourcesSkipped, keys.AssetsFound));

        // Each analyzer reports each vault that refused, once, and the type of the entry says which of the two could not be read.
        Assert.Equal(8, result.Skipped.Count);
        foreach (var (name, reason, code) in Refusals)
        {
            var skipped = Assert.Single(result.Skipped, item => item.ResourceId == ArmIdOf(name) && item.ResourceType == "Microsoft.KeyVault/vaults");
            Assert.Equal((reason, code, "azure"), (skipped.Reason, skipped.ErrorCode, skipped.ProviderName));
            var skippedKeys = Assert.Single(result.Skipped, item => item.ResourceId == ArmIdOf(name) && item.ResourceType == "Microsoft.KeyVault/vaults/keys");
            Assert.Equal((reason, code, "azure"), (skippedKeys.Reason, skippedKeys.ErrorCode, skippedKeys.ProviderName));
        }
    }

    [Fact]
    public async Task The_assets_of_the_engine_scan_equal_what_the_facade_returns_for_the_same_vault()
    {
        using var harness = new AzureTestHarness();
        var provider = harness.CreateProvider();
        var scanner = harness.CreateScanner();

        var result = await harness.RunAsync(provider, cancellationToken: TestContext.Current.CancellationToken);
        var vault = (await scanner.GetKeyVaultsAsync(Subscription, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken)).Single(item => item.Name == "kv-qday-main");
        var scan = await scanner.GetVulnerableCertificatesAsync(vault, cancellationToken: TestContext.Current.CancellationToken);

        var certificates = CertificatesOf(result).OrderBy(asset => asset.Id, StringComparer.Ordinal).ToArray();
        var expected = scan.Certificates.Select(certificate => certificate.Asset).OrderBy(asset => asset.Id, StringComparer.Ordinal).ToArray();
        Assert.Equal(12, expected.Length);
        Assert.Equal(expected.Length, certificates.Length);
        for (var i = 0; i < expected.Length; i++)
        {
            Assert.Equivalent(expected[i], certificates[i], strict: true);
        }

        // The keys of the engine scan are the keys of the facade, too.
        var keyScan = await scanner.GetKeysAsync(vault, TestContext.Current.CancellationToken);
        var expectedKeys = keyScan.Keys.Select(key => key.Asset).OrderBy(asset => asset.Id, StringComparer.Ordinal).ToArray();
        var keys = KeysOf(result).OrderBy(asset => asset.Id, StringComparer.Ordinal).ToArray();
        Assert.Equal(7, expectedKeys.Length);
        Assert.Equal(expectedKeys.Length, keys.Length);
        for (var i = 0; i < expectedKeys.Length; i++)
        {
            Assert.Equivalent(expectedKeys[i], keys[i], strict: true);
        }
    }

    [Fact]
    public async Task A_direct_vault_target_gives_the_twelve_certificates_and_the_seven_keys_and_sends_no_request_to_the_resource_manager()
    {
        using var harness = new AzureTestHarness();
        var provider = harness.CreateProvider(configureOptions: options => options.Targets.Add(AzureScanTarget.KeyVault(CertificateFixtures.MainVaultUri)));

        var result = await harness.RunAsync(provider, cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(ScanStatus.Complete, result.Status);
        Assert.Equal(19, result.Assets.Count);
        Assert.Equal(12, CertificatesOf(result).Length);
        Assert.Equal(7, KeysOf(result).Length);
        Assert.Equal(2, result.Scopes.Count);
        Assert.All(result.Scopes, outcome => Assert.Equal(("vault", "https://kv-qday-main.vault.azure.net", ScopeStatus.Completed), (outcome.Scope.Kind, outcome.Scope.Id, outcome.Status)));
        Assert.Equal(("azure.keyvault.certificates", 1, 0, 12), (result.Scopes[0].AnalyzerId, result.Scopes[0].ResourcesExamined, result.Scopes[0].ResourcesSkipped, result.Scopes[0].AssetsFound));
        Assert.Equal(("azure.keyvault.keys", 1, 0, 7), (result.Scopes[1].AnalyzerId, result.Scopes[1].ResourcesExamined, result.Scopes[1].ResourcesSkipped, result.Scopes[1].AssetsFound));

        // The scope of a vault target is the vault: that is the scope ID of its assets.
        Assert.All(result.Assets, asset => Assert.Equal("https://kv-qday-main.vault.azure.net", asset.Location.ScopeId));
        Assert.DoesNotContain(harness.Handler.Requests, IsManagementHost);
    }

    [Fact]
    public async Task A_vault_that_is_in_the_subscription_and_a_direct_target_is_read_once()
    {
        using var harness = new AzureTestHarness();
        var provider = harness.CreateProvider(configureOptions: options =>
        {
            options.Targets.Add(AzureScanTarget.Subscription(Subscription));
            options.Targets.Add(AzureScanTarget.KeyVault(CertificateFixtures.MainVaultUri));
        });

        var result = await harness.RunAsync(provider, cancellationToken: TestContext.Current.CancellationToken);

        // Nineteen assets and not thirty-eight, and the certificate list and the key list of the main vault were each asked for once. (The authenticated requests are counted: the first
        // request of a vault without a token depends on the tests that ran before, see the remarks of the replay handler.)
        Assert.Equal(19, result.Assets.Count);
        Assert.Single(harness.Handler.Requests, request => request.Authenticated && IsMainList(request));
        Assert.Single(harness.Handler.Requests, request => request.Authenticated && KeyFixtures.IsListOf(request, CertificateFixtures.MainHost));
        foreach (var name in CertificateFixtures.MainNames())
        {
            Assert.Single(harness.Handler.Requests, request => request.Authenticated && CertificateFixtures.IsGetOf(request, name));
        }

        foreach (var name in KeyFixtures.StandaloneNames())
        {
            Assert.Single(harness.Handler.Requests, request => request.Authenticated && KeyFixtures.IsGetOf(request, name));
        }

        // Four scopes (the vault and the subscription, each for the two analyzers): the vault is read completely and the subscription has four vaults that refuse (the main vault is not among the vaults it reads).
        Assert.Equal(4, result.Scopes.Count);
        foreach (var (analyzerId, assets) in new[] { ("azure.keyvault.certificates", 12), ("azure.keyvault.keys", 7) })
        {
            var vaultScope = Assert.Single(result.Scopes, item => item.Scope.Kind == "vault" && item.AnalyzerId == analyzerId);
            var subscriptionScope = Assert.Single(result.Scopes, item => item.Scope.Kind == "subscription" && item.AnalyzerId == analyzerId);
            Assert.Equal((1, 0, assets), (vaultScope.ResourcesExamined, vaultScope.ResourcesSkipped, vaultScope.AssetsFound));
            Assert.Equal((0, 4, 0), (subscriptionScope.ResourcesExamined, subscriptionScope.ResourcesSkipped, subscriptionScope.AssetsFound));
        }
    }

    [Fact]
    public async Task A_direct_target_whose_host_does_not_resolve_is_skipped_and_nothing_was_scanned()
    {
        using var harness = new AzureTestHarness();
        var provider = harness.CreateProvider(configureOptions: options => options.Targets.Add(AzureScanTarget.KeyVault(new Uri("https://kv-qday-missing.vault.azure.net/"))));

        var result = await harness.RunAsync(provider, cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(ScanStatus.NothingScanned, result.Status);
        Assert.Empty(result.Assets);

        // Each analyzer reports the vault once, with its own resource type.
        Assert.Equal(2, result.Skipped.Count);
        var skipped = Assert.Single(result.Skipped, item => item.ResourceType == "Microsoft.KeyVault/vaults");
        Assert.Equal(("https://kv-qday-missing.vault.azure.net", SkipReason.Unreachable, "NameResolutionError"), (skipped.ResourceId, skipped.Reason, skipped.ErrorCode));
        var skippedKeys = Assert.Single(result.Skipped, item => item.ResourceType == "Microsoft.KeyVault/vaults/keys");
        Assert.Equal(("https://kv-qday-missing.vault.azure.net", SkipReason.Unreachable, "NameResolutionError"), (skippedKeys.ResourceId, skippedKeys.Reason, skippedKeys.ErrorCode));
    }

    [Fact]
    public async Task When_discovery_is_refused_the_scope_is_skipped_with_the_mapped_pair()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsVaultQuery, _ => CertificateFixtures.ServiceError(HttpStatusCode.Forbidden, "AuthorizationFailed"));
        var provider = harness.CreateProvider();

        var result = await harness.RunAsync(provider, cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(ScanStatus.NothingScanned, result.Status);
        Assert.Empty(result.Assets);

        // Each analyzer reports the scope once, with its own resource type, and each of the two outcomes is partial.
        Assert.Equal(2, result.Skipped.Count);
        var skipped = Assert.Single(result.Skipped, item => item.ResourceType == "Microsoft.KeyVault/vaults");
        Assert.Equal(("/subscriptions/" + Subscription, SkipReason.Forbidden, "AuthorizationFailed"), (skipped.ResourceId, skipped.Reason, skipped.ErrorCode));
        var skippedKeys = Assert.Single(result.Skipped, item => item.ResourceType == "Microsoft.KeyVault/vaults/keys");
        Assert.Equal(("/subscriptions/" + Subscription, SkipReason.Forbidden, "AuthorizationFailed"), (skippedKeys.ResourceId, skippedKeys.Reason, skippedKeys.ErrorCode));
        Assert.Equal(2, result.Scopes.Count);
        Assert.All(result.Scopes, outcome => Assert.Equal((0, 1, ScopeStatus.Partial), (outcome.ResourcesExamined, outcome.ResourcesSkipped, outcome.Status)));
        Assert.DoesNotContain(harness.Handler.Requests, request => request.Url.IdnHost.EndsWith(".vault.azure.net", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_row_without_a_vault_uri_is_reported_and_never_contacted()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsVaultQuery, _ => GraphAnswer([VaultRow("kv-qday-main", "https://kv-qday-main.vault.azure.net/"), VaultRow("kv-qday-nouri", null)]));
        var provider = harness.CreateProvider();

        var result = await harness.RunAsync(provider, cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(19, result.Assets.Count);
        const string NoUriId = "/subscriptions/" + Subscription + "/resourceGroups/rg-qday-sandbox/providers/Microsoft.KeyVault/vaults/kv-qday-nouri";
        Assert.Equal(2, result.Skipped.Count);
        var skipped = Assert.Single(result.Skipped, item => item.ResourceType == "Microsoft.KeyVault/vaults");
        Assert.Equal((NoUriId, SkipReason.Unsupported, "InvalidVaultUri"), (skipped.ResourceId, skipped.Reason, skipped.ErrorCode));
        var skippedKeys = Assert.Single(result.Skipped, item => item.ResourceType == "Microsoft.KeyVault/vaults/keys");
        Assert.Equal((NoUriId, SkipReason.Unsupported, "InvalidVaultUri"), (skippedKeys.ResourceId, skippedKeys.Reason, skippedKeys.ErrorCode));
        Assert.DoesNotContain(harness.Handler.Requests, request => request.Url.IdnHost.Contains("nouri", StringComparison.Ordinal));

        // The vault that was read completely is examined; the row that was not contacted is not.
        Assert.Equal(2, result.Scopes.Count);
        Assert.Equal(("azure.keyvault.certificates", 1, 1, 12), (result.Scopes[0].AnalyzerId, result.Scopes[0].ResourcesExamined, result.Scopes[0].ResourcesSkipped, result.Scopes[0].AssetsFound));
        Assert.Equal(("azure.keyvault.keys", 1, 1, 7), (result.Scopes[1].AnalyzerId, result.Scopes[1].ResourcesExamined, result.Scopes[1].ResourcesSkipped, result.Scopes[1].AssetsFound));
    }

    // A hostile service: the certificate list of the main vault links to another host. The guard refuses the request for that link, and the whole scan stops.
    [Fact]
    public async Task A_hostile_paging_link_makes_the_scan_throw_the_refusal_of_the_guard()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(
            IsMainList,
            _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{\"value\":[],\"nextLink\":\"https://evil.example/certificates?api-version=2026-04-01\"}"));
        var provider = harness.CreateProvider();

        await Assert.ThrowsAsync<ReadOnlyGuardException>(() => harness.RunAsync(provider, cancellationToken: TestContext.Current.CancellationToken));

        Assert.DoesNotContain(harness.Handler.Requests, request => request.Url.IdnHost == "evil.example");
    }

    // A vault with a host of its own (the Key Vault client remembers a challenge for the whole process) whose challenge passes the client's own check and asks for another
    // scope: the credential wrapper refuses it, and the scan stops.
    [Fact]
    public async Task A_hostile_challenge_on_one_vault_of_a_subscription_scan_makes_the_scan_throw_the_refusal_of_the_guard()
    {
        using var harness = new AzureTestHarness();
        const string Host = "kv-qday-engine-evil.vault.azure.net";
        harness.Handler.Override(IsVaultQuery, _ => GraphAnswer([.. FixtureVaultRows(), VaultRow("kv-qday-engine-evil", "https://" + Host + "/")]));
        harness.Handler.Override(request => request.Url.IdnHost == Host && !request.Authenticated, _ => Challenge("resource=\"https://azure.net\""));
        var provider = harness.CreateProvider();

        await Assert.ThrowsAsync<ReadOnlyGuardException>(() => harness.RunAsync(provider, cancellationToken: TestContext.Current.CancellationToken));

        Assert.DoesNotContain(harness.Credential.Requests, request => request.Scopes.Any(scope => scope.Contains("azure.net/", StringComparison.Ordinal) && !scope.StartsWith("https://vault.azure.net", StringComparison.Ordinal) && !scope.StartsWith("https://management.azure.com", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task The_whole_engine_scan_only_reads_and_only_asks_for_the_two_scopes()
    {
        using var harness = new AzureTestHarness();
        var provider = harness.CreateProvider();

        await harness.RunAsync(provider, cancellationToken: TestContext.Current.CancellationToken);

        Assert.NotEmpty(harness.Handler.Requests);
        Assert.All(harness.Handler.Requests, request => Assert.True(request.Method == "GET" || IsGraph(request), $"{request.Method} {request.Url.AbsolutePath} is not read-only."));
        Assert.All(harness.Handler.Requests.Where(IsManagementHost), request => Assert.True(request.Method == "GET" || IsGraph(request)));
        Assert.DoesNotContain(harness.Handler.Requests, request => request.Url.AbsolutePath.Contains("/secrets", StringComparison.Ordinal));

        // The keys of the vault were read, and only through the two key routes: the list, and the current version of a standalone key. Never a version, an operation or a key of a certificate.
        Assert.Contains(harness.Handler.Requests, request => request.Authenticated && KeyFixtures.IsListOf(request, CertificateFixtures.MainHost));
        Assert.All(
            harness.Handler.Requests.Where(KeyFixtures.IsKeyRequest),
            request => Assert.True(KeyFixtures.IsListOf(request, request.Url.IdnHost) || KeyFixtures.StandaloneNames().Any(name => request.Url.AbsolutePath == "/keys/" + name + "/"), request.Url.AbsolutePath));
        Assert.Equal(["https://management.azure.com//.default", "https://vault.azure.net/.default"], harness.Credential.Scopes);
    }

    [Fact]
    public async Task Nothing_of_a_service_error_reaches_a_result_or_a_log_line_at_information_or_above()
    {
        using var harness = new AzureTestHarness();
        var logs = new ListLoggerFactory();
        var provider = harness.CreateProvider(configureOptions: options =>
        {
            options.Targets.Add(AzureScanTarget.Subscription(Subscription));
            options.Targets.Add(AzureScanTarget.Subscription(MissingSubscription));
            options.Targets.Add(AzureScanTarget.ManagementGroup(MissingManagementGroup));
        });

        var result = await harness.RunAsync(provider, loggerFactory: logs, cancellationToken: TestContext.Current.CancellationToken);

        var codes = result.Skipped.Select(skipped => skipped.ErrorCode ?? string.Empty).Concat(result.UnresolvedTargets.Select(target => target.ErrorCode ?? string.Empty)).ToArray();
        Assert.Equal(10, codes.Length);
        Assert.All(codes, code =>
        {
            Assert.DoesNotMatch(CertificateFixtures.Guid(), code);
            Assert.DoesNotMatch(CertificateFixtures.IpAddress(), code);
            Assert.DoesNotContain(' ', code);
        });
        Assert.Equal(2, result.UnresolvedTargets.Count);

        var lines = logs.Entries.Where(entry => entry.Level >= LogLevel.Information).ToArray();
        Assert.NotEmpty(lines);
        Assert.All(lines, entry =>
        {
            Assert.DoesNotMatch(CertificateFixtures.Guid(), entry.Message);
            Assert.DoesNotMatch(CertificateFixtures.IpAddress(), entry.Message);
            Assert.DoesNotContain("Caller", entry.Message, StringComparison.Ordinal);
            Assert.DoesNotContain("not authorized", entry.Message, StringComparison.Ordinal);
            Assert.DoesNotContain("could not be found", entry.Message, StringComparison.Ordinal);
            Assert.False(entry.HasException);
        });
    }

    [Fact]
    public async Task A_cancelled_token_makes_the_run_throw()
    {
        using var harness = new AzureTestHarness();
        var provider = harness.CreateProvider();
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => harness.RunAsync(provider, cancellationToken: cancelled.Token));

        Assert.Empty(harness.Handler.Requests);
    }

    // Section 19.8: the caller cancels while a request is in flight (the handler cancels the token and then throws an IOException), at each of four stages.
    [Theory]
    [InlineData("subscription list")]
    [InlineData("management group query")]
    [InlineData("vault discovery")]
    [InlineData("certificate list")]
    public async Task A_caller_that_cancels_while_a_request_is_in_flight_makes_the_run_throw_a_cancellation(string stage)
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        Func<RecordedRequest, bool> isStage;
        switch (stage)
        {
            case "subscription list":
                isStage = IsSubscriptionList;
                break;
            case "management group query":
                isStage = IsSubscriptionQuery;
                break;
            case "vault discovery":
                isStage = IsVaultQuery;
                break;
            default:
                isStage = IsMainList;
                break;
        }

        harness.Handler.Override(
            isStage,
            _ =>
            {
                source.Cancel();
                throw new IOException("The connection was torn down.");
            });
        var provider = harness.CreateProvider(configureOptions: options =>
        {
            switch (stage)
            {
                case "management group query":
                    options.Targets.Add(AzureScanTarget.ManagementGroup(ManagementGroup));
                    break;
                case "certificate list":
                    options.Targets.Add(AzureScanTarget.KeyVault(CertificateFixtures.MainVaultUri));
                    break;
            }
        });

        // The token of the exception is not asserted: for a stage that runs in a pair the engine throws with the token of its own linked source.
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => harness.RunAsync(provider, cancellationToken: source.Token));
    }

    // One provider is used for many runs, also at the same time: the cache of a run is the run's own, so two runs send one vault query each, and a run that fails does not
    // spoil the next one.
    [Fact]
    public async Task One_provider_serves_two_runs_at_the_same_time_with_a_cache_of_each()
    {
        using var harness = new AzureTestHarness();
        var provider = harness.CreateProvider();

        var results = await Task.WhenAll(harness.RunAsync(provider, cancellationToken: TestContext.Current.CancellationToken), harness.RunAsync(provider, cancellationToken: TestContext.Current.CancellationToken));

        Assert.All(results, result =>
        {
            Assert.Equal(ScanStatus.Partial, result.Status);
            Assert.Equal(19, result.Assets.Count);
        });

        // Both analyzers of a run take the vaults from the cache of the run: one query each, not one for each analyzer.
        Assert.Equal(2, harness.Handler.Requests.Count(IsVaultQuery));
    }

    [Fact]
    public async Task A_run_that_failed_discovery_does_not_spoil_the_next_run_of_the_same_provider()
    {
        using var harness = new AzureTestHarness();
        var refuse = true;
        harness.Handler.Override(request => IsVaultQuery(request) && Volatile.Read(ref refuse), _ => CertificateFixtures.ServiceError(HttpStatusCode.Forbidden, "AuthorizationFailed"));
        var provider = harness.CreateProvider();

        var first = await harness.RunAsync(provider, cancellationToken: TestContext.Current.CancellationToken);
        Volatile.Write(ref refuse, false);
        var second = await harness.RunAsync(provider, cancellationToken: TestContext.Current.CancellationToken);

        Assert.Empty(first.Assets);
        Assert.Equal(19, second.Assets.Count);
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net;

using Azure;
using Azure.Core;
using Azure.ResourceManager;

using Microsoft.Extensions.Logging;

using QDay.Azure.Internal;
using QDay.Core.Model;
using QDay.Core.Scoring;

namespace QDay.Azure.Tests;

public class AzureKeyVaultScannerTests
{
    private static readonly string[] VaultNames = ["kv-qday-main", "kv-qday-private", "kv-qday-rbac", "kv-qday-policy", "kv-qday-firewall"];

    private static readonly (string Name, int Score, FindingPriority Priority)[] ExpectedOrder =
    [
        ("rsa4096-root-ca", 80, FindingPriority.Critical),
        ("rsa2048-long", 65, FindingPriority.High),
        ("ec-p256-leaf", 50, FindingPriority.Medium),
        ("ec-p384-issued", 50, FindingPriority.Medium),
        ("ec-p384-leaf", 50, FindingPriority.Medium),
        ("ec-p521-leaf", 50, FindingPriority.Medium),
        ("rsa2048-disabled", 50, FindingPriority.Medium),
        ("rsa2048-leaf", 50, FindingPriority.Medium),
        ("rsa2048-rotated", 50, FindingPriority.Medium),
        ("rsa3072-leaf", 50, FindingPriority.Medium),
        ("rsa4096-leaf", 50, FindingPriority.Medium),
        ("rsa2048-expired", 20, FindingPriority.Low),
    ];

    private static bool IsGraph(RecordedRequest request) => request.Method == "POST" && request.Url.AbsolutePath == "/providers/Microsoft.ResourceGraph/resources";

    private static bool IsManagementHost(RecordedRequest request) => request.Url.IdnHost == "management.azure.com";

    private static async Task<AzureKeyVault> VaultAsync(AzureKeyVaultScanner scanner, string name)
    {
        var vaults = await scanner.GetKeyVaultsAsync(CertificateFixtures.SubscriptionId, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken);
        return vaults.Single(vault => vault.Name == name);
    }

    [Fact]
    public async Task The_vaults_of_the_subscription_are_listed_in_the_order_of_the_service()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();

        var vaults = await scanner.GetKeyVaultsAsync(CertificateFixtures.SubscriptionId, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken);

        var rows = FixtureJson.Rows("graph-vaults-all").EnumerateArray().ToArray();
        Assert.Equal(5, vaults.Count);
        for (var i = 0; i < rows.Length; i++)
        {
            var row = rows[i];
            var vault = vaults[i];
            Assert.Equal(row.GetProperty("name").GetString(), vault.Name);
            Assert.Equal(new Uri(row.GetProperty("vaultUri").GetString()!), vault.VaultUri);
            Assert.Equal(row.GetProperty("id").GetString(), vault.ResourceId);
            Assert.Equal(CertificateFixtures.SubscriptionId, vault.SubscriptionId);
            Assert.Equal(row.GetProperty("resourceGroup").GetString(), vault.ResourceGroup);
            Assert.Equal(row.GetProperty("location").GetString(), vault.Location);
            Assert.Equal(CertificateFixtures.TenantId, vault.TenantId);
            Assert.Equal(row.GetProperty("enableRbacAuthorization").GetInt32() == 1, vault.UsesRbacAuthorization);
            Assert.Equal(row.GetProperty("publicNetworkAccess").GetString(), vault.PublicNetworkAccess);
        }

        Assert.Equal("Disabled", vaults.Single(vault => vault.Name == "kv-qday-private").PublicNetworkAccess);
        harness.AssertNoUnmatched();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-a-guid")]
    [InlineData("11111111111111111111111111111111")]
    [InlineData(" 11111111-1111-1111-1111-111111111111")]
    [InlineData("{11111111-1111-1111-1111-111111111111}")]
    [InlineData("11111111-1111-1111-1111-111111111111 ")]
    public void A_subscription_that_is_not_a_GUID_throws_at_the_call_and_sends_nothing(string? subscriptionId)
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();

        var exception = Assert.Throws<ArgumentException>(() => scanner.GetKeyVaultsAsync(subscriptionId!, TestContext.Current.CancellationToken));

        Assert.Equal("subscriptionId", exception.ParamName);
        Assert.Empty(harness.Handler.Requests);
    }

    [Fact]
    public async Task An_upper_case_subscription_ID_is_accepted()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsGraph, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{\"totalRecords\":0,\"count\":0,\"data\":[],\"resultTruncated\":\"false\"}"));
        var scanner = harness.CreateScanner();

        var vaults = await scanner.GetKeyVaultsAsync("00000000-0000-0000-0000-0000000000AA", TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken);

        Assert.Empty(vaults);
    }

    [Fact]
    public async Task A_refused_query_throws_the_sdk_exception()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsGraph, _ => CertificateFixtures.ServiceError(HttpStatusCode.Forbidden, "Forbidden"));
        var scanner = harness.CreateScanner();

        var exception = await Assert.ThrowsAsync<RequestFailedException>(async () =>
            await scanner.GetKeyVaultsAsync(CertificateFixtures.SubscriptionId, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken));

        Assert.Equal(403, exception.Status);
    }

    [Fact]
    public async Task A_repeated_skip_token_yields_the_rows_and_then_throws()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(
            IsGraph,
            _ => FixtureReplayHandler.JsonResponse(
                HttpStatusCode.OK,
                "{\"totalRecords\":9,\"count\":1,\"data\":[{\"id\":\"/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-qday-main/providers/Microsoft.KeyVault/vaults/kv-qday-main\",\"name\":\"kv-qday-main\",\"subscriptionId\":\"11111111-1111-1111-1111-111111111111\",\"vaultUri\":\"https://kv-qday-main.vault.azure.net/\"}],\"resultTruncated\":\"false\",\"$skipToken\":\"same-token\"}"));
        var scanner = harness.CreateScanner();
        var seen = new List<string>();

        await Assert.ThrowsAsync<InvalidDataException>(async () =>
        {
            await foreach (var vault in scanner.GetKeyVaultsAsync(CertificateFixtures.SubscriptionId, TestContext.Current.CancellationToken))
            {
                seen.Add(vault.Name);
            }
        });

        Assert.NotEmpty(seen);
        Assert.All(seen, name => Assert.Equal("kv-qday-main", name));
    }

    [Fact]
    public async Task Rows_that_cannot_be_used_are_dropped_and_counted_once_in_a_warning()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(
            IsGraph,
            _ => FixtureReplayHandler.JsonResponse(
                HttpStatusCode.OK,
                "{\"totalRecords\":3,\"count\":3,\"data\":[{\"name\":\"no-id\"},{\"id\":\"/x/y/z/a\",\"name\":\"no-subscription\"},{\"id\":\"/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv-a\",\"name\":\"kv-a\",\"subscriptionId\":\"11111111-1111-1111-1111-111111111111\",\"vaultUri\":\"https://evil.example/\"}],\"resultTruncated\":\"false\"}"));
        var logs = new ListLoggerFactory();
        var scanner = harness.CreateScanner(loggerFactory: logs);

        var vaults = await scanner.GetKeyVaultsAsync(CertificateFixtures.SubscriptionId, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken);

        var vault = Assert.Single(vaults);
        Assert.Null(vault.VaultUri);
        var warning = Assert.Single(logs.Entries, entry => entry.Level == LogLevel.Warning);
        Assert.Equal("Resource Graph returned 2 row(s) that could not be used and were dropped.", warning.Message);
    }

    [Fact]
    public async Task The_main_vault_gives_twelve_certificates_in_score_order()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();
        var vault = await VaultAsync(scanner, "kv-qday-main");

        var scan = await scanner.GetVulnerableCertificatesAsync(vault, cancellationToken: TestContext.Current.CancellationToken);

        Assert.True(scan.IsComplete);
        Assert.Equal(12, scan.CertificatesExamined);
        Assert.Empty(scan.Skipped);
        Assert.Equal(vault, scan.Vault);
        Assert.Equal(ExpectedOrder, scan.Certificates.Select(certificate => (certificate.Asset.Name, certificate.Score, certificate.Priority)));
        Assert.All(scan.Certificates, certificate =>
        {
            Assert.All(certificate.Findings, finding => Assert.Equal("QDAY1001", finding.RuleId));
            Assert.Equal("/subscriptions/11111111-1111-1111-1111-111111111111", certificate.Asset.Location.ScopeId);
            Assert.Equal(CertificateFixtures.MainArmId, certificate.Asset.Location.ParentResourceId);
            Assert.Equal(CertificateFixtures.TenantId, certificate.Asset.Location.AccountId);
            Assert.Equal("westus", certificate.Asset.Location.Region);
        });
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task The_findings_of_a_certificate_are_ordered_by_score_then_rule()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();

        var scan = await scanner.GetVulnerableCertificatesAsync(CertificateFixtures.MainVaultUri, cancellationToken: TestContext.Current.CancellationToken);

        Assert.All(scan.Certificates, certificate =>
        {
            Assert.NotEmpty(certificate.Findings);
            Assert.Equal(certificate.Findings.OrderByDescending(f => f.Score).ThenBy(f => f.RuleId, StringComparer.Ordinal), certificate.Findings);
            Assert.Equal(certificate.Findings[0].Score, certificate.Score);
            Assert.Equal(certificate.Findings.Max(f => f.Priority), certificate.Priority);
        });
    }

    [Fact]
    public async Task A_minimum_priority_of_high_keeps_the_two_certificates_and_still_counts_all_twelve()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();
        var vault = await VaultAsync(scanner, "kv-qday-main");

        var scan = await scanner.GetVulnerableCertificatesAsync(vault, FindingPriority.High, TestContext.Current.CancellationToken);

        Assert.Equal(["rsa4096-root-ca", "rsa2048-long"], scan.Certificates.Select(certificate => certificate.Asset.Name));
        Assert.Equal(12, scan.CertificatesExamined);
        Assert.True(scan.IsComplete);
    }

    [Theory]
    [InlineData("kv-qday-rbac", SkipReason.Forbidden, "ForbiddenByRbac")]
    [InlineData("kv-qday-policy", SkipReason.Forbidden, "AccessDenied")]
    [InlineData("kv-qday-firewall", SkipReason.NetworkDenied, "ForbiddenByFirewall")]
    [InlineData("kv-qday-private", SkipReason.NetworkDenied, "ForbiddenByConnection")]
    public async Task A_vault_that_refuses_access_is_not_complete_and_says_why(string name, SkipReason reason, string code)
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();
        var vault = await VaultAsync(scanner, name);

        var scan = await scanner.GetVulnerableCertificatesAsync(vault, cancellationToken: TestContext.Current.CancellationToken);

        Assert.False(scan.IsComplete);
        Assert.Equal(0, scan.CertificatesExamined);
        Assert.Empty(scan.Certificates);
        var skipped = Assert.Single(scan.Skipped);
        Assert.Equal((reason, code, vault.ResourceId), (skipped.Reason, skipped.ErrorCode, skipped.ResourceId));
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task A_vault_with_one_unreadable_certificate_is_not_complete()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Alias("kv-main-get-rsa2048-leaf", "kv-main-get-missing");
        var scanner = harness.CreateScanner();

        var scan = await scanner.GetVulnerableCertificatesAsync(CertificateFixtures.MainVaultUri, cancellationToken: TestContext.Current.CancellationToken);

        Assert.False(scan.IsComplete);
        Assert.Equal(11, scan.CertificatesExamined);
        Assert.Equal(11, scan.Certificates.Count);
        Assert.Single(scan.Skipped);
    }

    [Fact]
    public async Task A_uri_and_FromUri_give_the_same_certificates_without_a_request_to_resource_manager()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();

        var byUri = await scanner.GetVulnerableCertificatesAsync(new Uri("https://kv-qday-main.vault.azure.net"), cancellationToken: TestContext.Current.CancellationToken);
        var byVault = await scanner.GetVulnerableCertificatesAsync(AzureKeyVault.FromUri(new Uri("https://kv-qday-main.vault.azure.net")), cancellationToken: TestContext.Current.CancellationToken);

        foreach (var scan in new[] { byUri, byVault })
        {
            Assert.True(scan.IsComplete);
            Assert.Equal(12, scan.Certificates.Count);
            Assert.Equal(ExpectedOrder.Select(e => e.Name), scan.Certificates.Select(certificate => certificate.Asset.Name));
            Assert.All(scan.Certificates, certificate =>
            {
                Assert.Equal("https://kv-qday-main.vault.azure.net", certificate.Asset.Location.ScopeId);
                Assert.Equal("https://kv-qday-main.vault.azure.net", certificate.Asset.Location.ParentResourceId);
            });
        }

        Assert.DoesNotContain(harness.Handler.Requests, IsManagementHost);
        Assert.Equal("kv-qday-main", byUri.Vault.Name);
        Assert.Equal(new Uri("https://kv-qday-main.vault.azure.net/"), byUri.Vault.VaultUri);
        harness.AssertNoUnmatched();
    }

    [Fact]
    public void FromUri_fills_only_the_name_and_the_URI()
    {
        var vault = AzureKeyVault.FromUri(new Uri("https://KV-QDAY-MAIN.vault.azure.net:443"));

        Assert.Equal(
            new AzureKeyVault { Name = "kv-qday-main", VaultUri = new Uri("https://kv-qday-main.vault.azure.net/") },
            vault);
    }

    [Theory]
    [InlineData("https://evil.example/")]
    [InlineData("http://kv-qday-main.vault.azure.net/")]
    [InlineData("https://kv-qday-main.vault.azure.net/certificates")]
    [InlineData("https://kv-qday-main.vault.azure.net/?x=1")]
    [InlineData("https://user@kv-qday-main.vault.azure.net/")]
    [InlineData("https://kv-qday-main.vault.azure.net:8443/")]
    [InlineData("https://kv-qday-main.vault.azure.net./")]
    [InlineData("https://kv-qday-main.vault.usgovcloudapi.net/")]
    public async Task A_uri_that_is_not_a_vault_of_the_cloud_throws_and_sends_nothing(string uri)
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();

        await Assert.ThrowsAsync<ArgumentException>(() => scanner.GetVulnerableCertificatesAsync(new Uri(uri), cancellationToken: TestContext.Current.CancellationToken));

        Assert.Empty(harness.Handler.Requests);
    }

    [Fact]
    public async Task A_vault_of_another_cloud_throws_and_sends_nothing()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();
        var vault = new AzureKeyVault { Name = "kv-qday-main", VaultUri = new Uri("https://kv-qday-main.vault.usgovcloudapi.net/") };

        await Assert.ThrowsAsync<ArgumentException>(() => scanner.GetVulnerableCertificatesAsync(vault, cancellationToken: TestContext.Current.CancellationToken));

        Assert.Empty(harness.Handler.Requests);
    }

    [Fact]
    public async Task A_vault_without_a_URI_gives_the_invalid_vault_URI_result_without_a_request()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();
        var vault = new AzureKeyVault { Name = "kv-odd", ResourceId = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv-odd" };

        var scan = await scanner.GetVulnerableCertificatesAsync(vault, cancellationToken: TestContext.Current.CancellationToken);
        var byName = await scanner.GetVulnerableCertificatesAsync(new AzureKeyVault { Name = "kv-odd" }, cancellationToken: TestContext.Current.CancellationToken);

        Assert.False(scan.IsComplete);
        Assert.Equal(0, scan.CertificatesExamined);
        Assert.Empty(scan.Certificates);
        var skipped = Assert.Single(scan.Skipped);
        Assert.Equal(vault.ResourceId, skipped.ResourceId);
        Assert.Equal("Microsoft.KeyVault/vaults", skipped.ResourceType);
        Assert.Equal((SkipReason.Unsupported, "InvalidVaultUri", "azure"), (skipped.Reason, skipped.ErrorCode, skipped.ProviderName));
        Assert.Equal("kv-odd", Assert.Single(byName.Skipped).ResourceId);
        Assert.Empty(harness.Handler.Requests);
    }

    [Fact]
    public async Task Bad_arguments_throw_the_documented_exceptions()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();
        var vault = AzureKeyVault.FromUri(CertificateFixtures.MainVaultUri);

        await Assert.ThrowsAsync<ArgumentNullException>(() => scanner.GetVulnerableCertificatesAsync((AzureKeyVault)null!, cancellationToken: TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<ArgumentNullException>(() => scanner.GetVulnerableCertificatesAsync((Uri)null!, cancellationToken: TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => scanner.GetVulnerableCertificatesAsync(vault, (FindingPriority)99, TestContext.Current.CancellationToken));

        Assert.Empty(harness.Handler.Requests);
    }

    [Fact]
    public void A_null_credential_throws()
    {
        Assert.Throws<ArgumentNullException>(() => new AzureKeyVaultScanner((TokenCredential)null!));
    }

    [Fact]
    public void A_credential_alone_is_enough()
    {
        using var harness = new AzureTestHarness();

        var scanner = new AzureKeyVaultScanner(harness.Credential);

        Assert.NotNull(scanner);
        Assert.Empty(harness.Credential.Requests);
    }

    [Fact]
    public void No_options_builds_a_scanner_with_the_default_credential_and_sends_nothing()
    {
        var scanner = new AzureKeyVaultScanner();

        Assert.NotNull(scanner);
    }

    [Fact]
    public void Invalid_options_throw()
    {
        using var harness = new AzureTestHarness();
        var options = harness.CreateOptions();
        options.MaxConcurrentVaults = 0;

        Assert.Throws<ArgumentException>(() => new AzureKeyVaultScanner(options));
    }

    [Fact]
    public async Task The_options_are_copied_when_the_scanner_is_created()
    {
        using var harness = new AzureTestHarness();
        var options = harness.CreateOptions();
        options.ProviderName = "first";
        var scanner = new AzureKeyVaultScanner(options, new FindingEvaluator(timeProvider: FixedTimeProvider.Start2027));
        options.ProviderName = "second";
        options.ArmEnvironment = ArmEnvironment.AzureChina;

        var scan = await scanner.GetVulnerableCertificatesAsync(new Uri("https://kv-qday-rbac.vault.azure.net/"), cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal("first", Assert.Single(scan.Skipped).ProviderName);
    }

    [Fact]
    public async Task The_whole_walk_only_reads_and_only_asks_for_the_two_scopes()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();

        var vaults = await scanner.GetKeyVaultsAsync(CertificateFixtures.SubscriptionId, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken);
        foreach (var vault in vaults)
        {
            _ = await scanner.GetVulnerableCertificatesAsync(vault, cancellationToken: TestContext.Current.CancellationToken);
        }

        Assert.Equal(VaultNames.Order(StringComparer.Ordinal), vaults.Select(v => v.Name).Order(StringComparer.Ordinal));
        Assert.NotEmpty(harness.Handler.Requests);
        Assert.All(harness.Handler.Requests, request => Assert.True(request.Method == "GET" || IsGraph(request), $"{request.Method} {request.Url.AbsolutePath} is not read-only."));
        Assert.All(harness.Handler.Requests.Where(IsManagementHost), request => Assert.True(request.Method == "GET" || IsGraph(request)));
        Assert.DoesNotContain(harness.Handler.Requests, request => request.Url.AbsolutePath.Contains("/secrets", StringComparison.Ordinal) || request.Url.AbsolutePath.Contains("/keys", StringComparison.Ordinal));
        Assert.Equal(["https://management.azure.com//.default", "https://vault.azure.net/.default"], harness.Credential.Scopes);
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task Nothing_of_a_service_error_reaches_a_result_or_a_log_line_at_information_or_above()
    {
        using var harness = new AzureTestHarness();
        var logs = new ListLoggerFactory();
        var scanner = harness.CreateScanner(loggerFactory: logs);

        var vaults = await scanner.GetKeyVaultsAsync(CertificateFixtures.SubscriptionId, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken);
        var scans = new List<KeyVaultCertificateScan>();
        foreach (var vault in vaults)
        {
            scans.Add(await scanner.GetVulnerableCertificatesAsync(vault, cancellationToken: TestContext.Current.CancellationToken));
        }

        var codes = scans.SelectMany(scan => scan.Skipped).Select(skipped => skipped.ErrorCode ?? string.Empty).ToArray();
        Assert.Equal(4, codes.Length);
        Assert.All(codes, code =>
        {
            Assert.DoesNotMatch(CertificateFixtures.Guid(), code);
            Assert.DoesNotMatch(CertificateFixtures.IpAddress(), code);
            Assert.DoesNotContain(' ', code);
        });

        var lines = logs.Entries.Where(entry => entry.Level >= LogLevel.Information).ToArray();
        Assert.NotEmpty(lines);
        Assert.All(lines, entry =>
        {
            Assert.DoesNotMatch(CertificateFixtures.Guid(), entry.Message);
            Assert.DoesNotMatch(CertificateFixtures.IpAddress(), entry.Message);
            Assert.DoesNotContain("Caller", entry.Message, StringComparison.Ordinal);
            Assert.DoesNotContain("not authorized", entry.Message, StringComparison.Ordinal);
            Assert.False(entry.HasException);
        });
    }

    [Fact]
    public async Task A_cancelled_token_throws_from_the_listing_and_from_both_reads()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();
        var vault = AzureKeyVault.FromUri(CertificateFixtures.MainVaultUri);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await scanner.GetKeyVaultsAsync(CertificateFixtures.SubscriptionId, cancelled.Token).ToListAsync(CancellationToken.None));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => scanner.GetVulnerableCertificatesAsync(vault, cancellationToken: cancelled.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => scanner.GetVulnerableCertificatesAsync(CertificateFixtures.MainVaultUri, cancellationToken: cancelled.Token));

        Assert.Empty(harness.Handler.Requests);
    }

    [Fact]
    public async Task Concurrent_reads_of_the_same_scanner_give_the_same_result()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();

        var scans = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => scanner.GetVulnerableCertificatesAsync(CertificateFixtures.MainVaultUri, cancellationToken: TestContext.Current.CancellationToken)));

        Assert.All(scans, scan =>
        {
            Assert.True(scan.IsComplete);
            Assert.Equal(ExpectedOrder.Select(e => e.Name), scan.Certificates.Select(certificate => certificate.Asset.Name));
        });
    }
}

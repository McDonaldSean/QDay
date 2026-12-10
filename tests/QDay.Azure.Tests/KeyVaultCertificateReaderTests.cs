// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net;

using Microsoft.Extensions.Logging;

using QDay.Azure.Internal;
using QDay.Core.Certificates;
using QDay.Core.Model;

namespace QDay.Azure.Tests;

public class KeyVaultCertificateReaderTests
{
    private static KeyVaultCertificateReader CreateReader(AzureTestHarness harness) => new(harness.CreateClients());

    private static Task<VaultReadResult> ReadAsync(AzureTestHarness harness, VaultToRead vault, ILogger? logger = null) =>
        CreateReader(harness).ReadAsync(vault, logger ?? Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance, TestContext.Current.CancellationToken);

    private static VaultToRead VaultOf(string name, string? publicNetworkAccess = null) => new()
    {
        VaultUri = new Uri("https://" + name + ".vault.azure.net/"),
        ScopeId = "/subscriptions/" + CertificateFixtures.SubscriptionId,
        ArmId = "/subscriptions/" + CertificateFixtures.SubscriptionId + "/resourceGroups/rg-qday-sandbox/providers/Microsoft.KeyVault/vaults/" + name,
        TenantId = CertificateFixtures.TenantId,
        Location = "westus",
        PublicNetworkAccess = publicNetworkAccess,
    };

    [Fact]
    public async Task The_main_vault_is_read_completely_in_list_order()
    {
        using var harness = new AzureTestHarness();
        var names = CertificateFixtures.MainNames();

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        Assert.Equal(12, names.Count);
        Assert.Equal(names, result.Assets.Select(asset => asset.Name));
        Assert.True(result.Completed);
        Assert.Empty(result.Skipped);
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task Every_asset_is_what_the_inspector_gives_for_the_recorded_certificate()
    {
        using var harness = new AzureTestHarness();
        var vault = CertificateFixtures.MainVault();

        var result = await ReadAsync(harness, vault);

        foreach (var asset in result.Assets)
        {
            var resourceId = "https://" + CertificateFixtures.MainHost + "/certificates/" + asset.Name;
            var location = new AssetLocation
            {
                ProviderId = "azure",
                ResourceId = resourceId,
                ResourceType = "Microsoft.KeyVault/vaults/certificates",
                AccountId = vault.TenantId,
                ScopeId = vault.ScopeId,
                ParentResourceId = vault.ArmId,
                Region = vault.Location,
            };
            var expected = CertificateInspector.Inspect(CertificateFixtures.Cer(asset.Name), location, asset.Name);

            Assert.Equal(resourceId, asset.Id);
            Assert.Equal(location, asset.Location);
            Assert.Equivalent(expected with { Properties = new Dictionary<string, string>() }, asset with { Properties = new Dictionary<string, string>() }, strict: true);
        }

        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task The_properties_are_the_state_the_vault_reported()
    {
        using var harness = new AzureTestHarness();

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        foreach (var asset in result.Assets)
        {
            Assert.Equal(
                new Dictionary<string, string>
                {
                    ["azure.keyVault.enabled"] = CertificateFixtures.Enabled(asset.Name) ? "true" : "false",
                    ["azure.keyVault.version"] = CertificateFixtures.Version(asset.Name),
                    ["azure.keyVault.issuer"] = CertificateFixtures.Issuer(asset.Name),
                },
                asset.Properties.ToDictionary());
        }

        Assert.Equal("false", result.Assets.Single(asset => asset.Name == "rsa2048-disabled").Properties["azure.keyVault.enabled"]);
    }

    [Fact]
    public async Task A_vault_without_an_ARM_ID_names_itself_by_its_host()
    {
        using var harness = new AzureTestHarness();
        var vault = new VaultToRead { VaultUri = CertificateFixtures.MainVaultUri, ScopeId = "https://" + CertificateFixtures.MainHost };

        var result = await ReadAsync(harness, vault);

        Assert.All(result.Assets, asset =>
        {
            Assert.Equal("https://" + CertificateFixtures.MainHost, asset.Location.ParentResourceId);
            Assert.Equal("https://" + CertificateFixtures.MainHost, asset.Location.ScopeId);
            Assert.Null(asset.Location.AccountId);
            Assert.Null(asset.Location.Region);
        });
    }

    [Theory]
    [InlineData("kv-qday-rbac", SkipReason.Forbidden, "ForbiddenByRbac")]
    [InlineData("kv-qday-policy", SkipReason.Forbidden, "AccessDenied")]
    [InlineData("kv-qday-firewall", SkipReason.NetworkDenied, "ForbiddenByFirewall")]
    [InlineData("kv-qday-private", SkipReason.NetworkDenied, "ForbiddenByConnection")]
    public async Task A_vault_that_refuses_access_is_skipped(string vaultName, SkipReason reason, string code)
    {
        using var harness = new AzureTestHarness();
        var vault = VaultOf(vaultName);

        var result = await ReadAsync(harness, vault);

        Assert.Empty(result.Assets);
        Assert.False(result.Completed);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal(reason, skipped.Reason);
        Assert.Equal(code, skipped.ErrorCode);
        Assert.Equal(vault.ArmId, skipped.ResourceId);
        Assert.Equal("Microsoft.KeyVault/vaults", skipped.ResourceType);
        Assert.Equal("azure", skipped.ProviderName);
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task A_vault_without_an_ARM_ID_is_skipped_by_its_host()
    {
        using var harness = new AzureTestHarness();

        var result = await ReadAsync(harness, new VaultToRead { VaultUri = new Uri("https://kv-qday-rbac.vault.azure.net/"), ScopeId = "https://kv-qday-rbac.vault.azure.net" });

        Assert.Equal("https://kv-qday-rbac.vault.azure.net", Assert.Single(result.Skipped).ResourceId);
    }

    [Fact]
    public async Task A_vault_name_that_does_not_resolve_is_unreachable()
    {
        using var harness = new AzureTestHarness();

        var result = await ReadAsync(harness, VaultOf("kv-qday-missing"));

        Assert.Empty(result.Assets);
        Assert.False(result.Completed);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal(SkipReason.Unreachable, skipped.Reason);
        Assert.Equal("NameResolutionError", skipped.ErrorCode);
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task Paging_follows_the_links_of_the_service()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Alias("kv-main-list", "kv-main-list-page1");

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        Assert.Equal(12, result.Assets.Count);
        Assert.True(result.Completed);
        var listed = harness.Handler.Requests.Where(request => CertificateFixtures.IsListOf(request, CertificateFixtures.MainHost)).Select(request => request.Url.Query).ToArray();
        Assert.Contains(listed, query => query.Contains("fixture-skiptoken-kv-1", StringComparison.Ordinal));
        Assert.Contains(listed, query => query.Contains("fixture-skiptoken-kv-2", StringComparison.Ordinal));
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task One_certificate_that_answers_404_is_skipped_and_the_vault_is_still_complete()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Alias("kv-main-get-rsa2048-leaf", "kv-main-get-missing");

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        Assert.Equal(11, result.Assets.Count);
        Assert.DoesNotContain(result.Assets, asset => asset.Name == "rsa2048-leaf");
        Assert.True(result.Completed);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal(SkipReason.NotFound, skipped.Reason);
        Assert.Equal("CertificateNotFound", skipped.ErrorCode);
        Assert.Equal("https://kv-qday-main.vault.azure.net/certificates/rsa2048-leaf", skipped.ResourceId);
        Assert.Equal("Microsoft.KeyVault/vaults/certificates", skipped.ResourceType);
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task A_throttled_list_skips_the_vault()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(request => CertificateFixtures.IsListOf(request, CertificateFixtures.MainHost), _ => CertificateFixtures.ServiceError(HttpStatusCode.TooManyRequests, "TooManyRequests"));

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        Assert.Empty(result.Assets);
        Assert.False(result.Completed);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal(SkipReason.Throttled, skipped.Reason);
        Assert.Equal("TooManyRequests", skipped.ErrorCode);
        Assert.Equal(CertificateFixtures.MainArmId, skipped.ResourceId);
    }

    [Fact]
    public async Task A_throttled_certificate_stops_the_vault_and_keeps_what_was_read()
    {
        using var harness = new AzureTestHarness();
        var names = CertificateFixtures.MainNames();
        harness.Handler.Override(request => CertificateFixtures.IsGetOf(request, names[2]), _ => CertificateFixtures.ServiceError(HttpStatusCode.TooManyRequests, "TooManyRequests"));

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        Assert.Equal(names.Take(2), result.Assets.Select(asset => asset.Name));
        Assert.False(result.Completed);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal((SkipReason.Throttled, "Microsoft.KeyVault/vaults", CertificateFixtures.MainArmId), (skipped.Reason, skipped.ResourceType, skipped.ResourceId));
        Assert.DoesNotContain(harness.Handler.Requests, request => CertificateFixtures.IsGetOf(request, names[3]));
    }

    [Fact]
    public async Task A_cer_that_is_not_a_certificate_is_unreadable()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(request => CertificateFixtures.IsGetOf(request, "rsa2048-leaf"), _ => CertificateFixtures.CertificateAnswer("rsa2048-leaf", [1, 2, 3, 4]));

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        Assert.Equal(11, result.Assets.Count);
        Assert.True(result.Completed);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal((SkipReason.Unsupported, "UnreadableCertificate"), (skipped.Reason, skipped.ErrorCode));
        Assert.Equal("https://kv-qday-main.vault.azure.net/certificates/rsa2048-leaf", skipped.ResourceId);
    }

    [Fact]
    public async Task A_certificate_without_content_is_skipped()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(
            request => CertificateFixtures.IsGetOf(request, "rsa2048-leaf"),
            _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{\"id\":\"https://kv-qday-main.vault.azure.net/certificates/rsa2048-leaf/00000000000000000000000000000009\",\"attributes\":{\"enabled\":true}}"));

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        var skipped = Assert.Single(result.Skipped);
        Assert.Equal((SkipReason.Unsupported, "NoCertificateContent"), (skipped.Reason, skipped.ErrorCode));
        Assert.Equal(11, result.Assets.Count);
    }

    [Fact]
    public async Task A_server_error_on_one_certificate_is_an_error_and_the_rest_is_read()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(request => CertificateFixtures.IsGetOf(request, "rsa2048-leaf"), _ => CertificateFixtures.ServiceError(HttpStatusCode.InternalServerError, "InternalServerError"));

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        Assert.Equal(11, result.Assets.Count);
        Assert.True(result.Completed);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal((SkipReason.Error, "InternalServerError"), (skipped.Reason, skipped.ErrorCode));
    }

    [Theory]
    [InlineData("contacts")]
    [InlineData("Issuers")]
    public async Task A_reserved_name_is_skipped_without_a_request(string reserved)
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(
            request => CertificateFixtures.IsListOf(request, CertificateFixtures.MainHost),
            _ => FixtureReplayHandler.JsonResponse(
                HttpStatusCode.OK,
                "{\"value\":[{\"id\":\"https://kv-qday-main.vault.azure.net/certificates/" + reserved + "\",\"attributes\":{\"enabled\":true}},{\"id\":\"https://kv-qday-main.vault.azure.net/certificates/rsa2048-leaf\",\"attributes\":{\"enabled\":true}}]}"));

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        Assert.Equal(["rsa2048-leaf"], result.Assets.Select(asset => asset.Name));
        Assert.True(result.Completed);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal((SkipReason.Unsupported, "ReservedCertificateName"), (skipped.Reason, skipped.ErrorCode));
        Assert.Equal("https://kv-qday-main.vault.azure.net/certificates/" + reserved, skipped.ResourceId);
        Assert.DoesNotContain(harness.Handler.Requests, request => request.Url.AbsolutePath.Contains(reserved, StringComparison.OrdinalIgnoreCase));
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task A_failure_in_the_middle_of_the_list_still_reads_the_names_collected_before_it()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Alias("kv-main-list", "kv-main-list-page1");
        harness.Handler.Override(
            request => CertificateFixtures.IsListOf(request, CertificateFixtures.MainHost) && request.Url.Query.Contains("fixture-skiptoken-kv-1", StringComparison.Ordinal),
            _ => CertificateFixtures.ServiceError(HttpStatusCode.TooManyRequests, "TooManyRequests"));

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        Assert.Equal(5, result.Assets.Count);
        Assert.False(result.Completed);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal(SkipReason.Throttled, skipped.Reason);
    }

    [Theory]
    [InlineData("https://evil.example/certificates?api-version=2026-04-01")]
    [InlineData("https://kv-qday-main.vault.azure.net/secrets?api-version=2026-04-01")]
    [InlineData("https://kv-qday-main.vault.azure.net:443/secrets/rsa2048-leaf?api-version=2026-04-01")]
    public async Task A_hostile_next_link_is_refused_by_the_guard_and_never_sent(string nextLink)
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(
            request => CertificateFixtures.IsListOf(request, CertificateFixtures.MainHost) && !request.Url.Query.Contains("hostile", StringComparison.Ordinal),
            _ => FixtureReplayHandler.JsonResponse(
                HttpStatusCode.OK,
                "{\"value\":[{\"id\":\"https://kv-qday-main.vault.azure.net/certificates/rsa2048-leaf\",\"attributes\":{\"enabled\":true}}],\"nextLink\":\"" + nextLink + "\"}"));

        await Assert.ThrowsAsync<ReadOnlyGuardException>(() => ReadAsync(harness, CertificateFixtures.MainVault()));

        Assert.DoesNotContain(harness.Handler.Requests, request => request.Url.IdnHost == "evil.example" || request.Url.AbsolutePath.StartsWith("/secrets", StringComparison.Ordinal));
        Assert.Single(harness.Handler.Requests, request => request.Url.IdnHost == CertificateFixtures.MainHost && request.Authenticated);
    }

    [Fact]
    public async Task A_cancelled_token_throws_and_is_not_a_skipped_entry()
    {
        using var harness = new AzureTestHarness();
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            CreateReader(harness).ReadAsync(CertificateFixtures.MainVault(), Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance, cancelled.Token));
    }

    [Fact]
    public async Task The_skipped_vault_warning_has_the_host_the_reason_and_the_code_and_nothing_else_from_the_service()
    {
        using var harness = new AzureTestHarness();
        var logs = new ListLoggerFactory();

        _ = await ReadAsync(harness, VaultOf("kv-qday-rbac"), logs.CreateLogger("test"));

        var warning = Assert.Single(logs.Entries, entry => entry.Level == LogLevel.Warning);
        Assert.Equal("Key Vault kv-qday-rbac.vault.azure.net was not read completely: Forbidden (ForbiddenByRbac).", warning.Message);
        Assert.False(warning.HasException);
        Assert.All(logs.Entries, entry =>
        {
            Assert.DoesNotContain("Caller", entry.Message, StringComparison.Ordinal);
            Assert.DoesNotContain("Assignment", entry.Message, StringComparison.Ordinal);
            Assert.DoesNotMatch(CertificateFixtures.Guid(), entry.Message);
            Assert.DoesNotMatch(CertificateFixtures.IpAddress(), entry.Message);
            Assert.False(entry.HasException);
        });
    }

    [Fact]
    public async Task A_vault_with_public_network_access_disabled_that_answers_forbidden_by_rbac_gets_a_hint()
    {
        using var harness = new AzureTestHarness();
        var logs = new ListLoggerFactory();

        _ = await ReadAsync(harness, VaultOf("kv-qday-rbac", publicNetworkAccess: "Disabled"), logs.CreateLogger("test"));

        Assert.Equal(2, logs.Entries.Count(entry => entry.Level == LogLevel.Warning));
        Assert.Contains(logs.Entries, entry => entry.Level == LogLevel.Warning && entry.Message.Contains("public network access disabled", StringComparison.Ordinal) && entry.Message.Contains("kv-qday-rbac.vault.azure.net", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("kv-qday-rbac", "Enabled")]
    [InlineData("kv-qday-rbac", null)]
    [InlineData("kv-qday-policy", "Disabled")]
    [InlineData("kv-qday-private", "Disabled")]
    public async Task The_hint_appears_only_for_ForbiddenByRbac_with_public_network_access_disabled(string vaultName, string? publicNetworkAccess)
    {
        using var harness = new AzureTestHarness();
        var logs = new ListLoggerFactory();

        _ = await ReadAsync(harness, VaultOf(vaultName, publicNetworkAccess), logs.CreateLogger("test"));

        Assert.Single(logs.Entries, entry => entry.Level == LogLevel.Warning);
    }

    [Fact]
    public async Task A_skipped_certificate_is_logged_at_debug_level_only()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Alias("kv-main-get-rsa2048-leaf", "kv-main-get-missing");
        var logs = new ListLoggerFactory();

        _ = await ReadAsync(harness, CertificateFixtures.MainVault(), logs.CreateLogger("test"));

        var entry = Assert.Single(logs.Entries);
        Assert.Equal(LogLevel.Debug, entry.Level);
        Assert.Equal("Certificate rsa2048-leaf in Key Vault kv-qday-main.vault.azure.net was skipped: NotFound (CertificateNotFound).", entry.Message);
    }
}

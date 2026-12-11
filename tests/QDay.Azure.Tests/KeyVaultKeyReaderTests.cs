// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net;

using Microsoft.Extensions.Logging;

using QDay.Azure.Internal;
using QDay.Core.Algorithms;
using QDay.Core.Model;
using QDay.Core.Scoring;

namespace QDay.Azure.Tests;

/// <summary>The reader of the keys of one vault, replaying the recorded fixtures of <c>kv-qday-main</c> and the four vaults that refuse.</summary>
public class KeyVaultKeyReaderTests
{
    private const string MainHostText = "kv-qday-main.vault.azure.net";

    private static KeyVaultKeyReader CreateReader(AzureTestHarness harness, int? maxListedKeys = null) =>
        maxListedKeys is { } max ? new KeyVaultKeyReader(harness.CreateClients(), max) : new KeyVaultKeyReader(harness.CreateClients());

    private static Task<VaultKeyReadResult> ReadAsync(AzureTestHarness harness, VaultToRead vault, ILogger? logger = null, int? maxListedKeys = null) =>
        CreateReader(harness, maxListedKeys).ReadAsync(vault, logger ?? Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance, TestContext.Current.CancellationToken);

    private static VaultToRead VaultOf(string name, string? publicNetworkAccess = null) => new()
    {
        VaultUri = new Uri("https://" + name + ".vault.azure.net/"),
        ScopeId = "/subscriptions/" + CertificateFixtures.SubscriptionId,
        ArmId = "/subscriptions/" + CertificateFixtures.SubscriptionId + "/resourceGroups/rg-qday-sandbox/providers/Microsoft.KeyVault/vaults/" + name,
        TenantId = CertificateFixtures.TenantId,
        Location = "westus",
        PublicNetworkAccess = publicNetworkAccess,
    };

    private static string ListOf(params string[] names) =>
        "{\"value\":[" + string.Join(",", names.Select(name => "{\"kid\":\"https://" + MainHostText + "/keys/" + name + "\",\"attributes\":{\"enabled\":true}}")) + "]}";

    private static bool IsList(RecordedRequest request) => KeyFixtures.IsListOf(request, CertificateFixtures.MainHost);

    [Fact]
    public async Task The_standalone_keys_of_the_main_vault_are_read_in_list_order_and_the_keys_of_certificates_are_counted()
    {
        using var harness = new AzureTestHarness();

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        Assert.Equal(KeyFixtures.StandaloneNames(), result.Assets.Select(asset => asset.Name));
        Assert.Equal(7, result.Assets.Count);
        Assert.Equal(12, result.CertificateKeysSkipped);
        Assert.Equal(KeyFixtures.ListedNames().Count, result.Assets.Count + result.CertificateKeysSkipped);
        Assert.True(result.Completed);
        Assert.Empty(result.Skipped);
        harness.AssertNoUnmatched();
    }

    // name, algorithm name, key size, roles in order.
    [Theory]
    [InlineData("key-rsa2048-wrap", "RSA-2048", AlgorithmFamily.Rsa, "KeyWrap")]
    [InlineData("key-rsa3072-sign", "RSA-3072", AlgorithmFamily.Rsa, "Signature")]
    [InlineData("key-rsa4096-all", "RSA-4096", AlgorithmFamily.Rsa, "KeyWrap")]
    [InlineData("key-ec-p256-sign", "EC-P-256", AlgorithmFamily.EllipticCurve, "Signature")]
    [InlineData("key-ec-p521-sign", "EC-P-521", AlgorithmFamily.EllipticCurve, "Signature")]
    [InlineData("key-ec-p256k-sign", "EC-secp256k1", AlgorithmFamily.EllipticCurve, "Signature")]
    [InlineData("key-rsa2048-disabled", "RSA-2048", AlgorithmFamily.Rsa, "KeyWrap")]
    public async Task Every_recorded_standalone_key_becomes_the_asset_of_its_algorithm_and_its_roles(string name, string algorithmName, AlgorithmFamily family, string roles)
    {
        using var harness = new AzureTestHarness();
        var vault = CertificateFixtures.MainVault();

        var result = await ReadAsync(harness, vault);

        var asset = result.Assets.Single(item => item.Name == name);
        var resourceId = "https://" + MainHostText + "/keys/" + name;
        Assert.Equal((resourceId, CryptoAssetKind.Key), (asset.Id, asset.Kind));
        Assert.Equal(
            new AssetLocation
            {
                ProviderId = "azure",
                ResourceId = resourceId,
                ResourceType = "Microsoft.KeyVault/vaults/keys",
                AccountId = vault.TenantId,
                ScopeId = vault.ScopeId,
                ParentResourceId = vault.ArmId,
                Region = vault.Location,
            },
            asset.Location);
        Assert.Equal(roles, Assert.Single(asset.Algorithms).Role.ToString());
        Assert.All(asset.Algorithms, use =>
        {
            Assert.Equal((algorithmName, family, QuantumSafety.Vulnerable), (use.Algorithm.Name, use.Algorithm.Family, use.Algorithm.Safety));
        });
        Assert.Equal(QuantumSafety.Vulnerable, asset.Safety);
        Assert.False(asset.IsQuantumSafe);
        Assert.Null(asset.Certificate);
    }

    [Fact]
    public async Task The_key_of_the_p256k_curve_has_the_algorithm_the_certificate_path_gives_for_secp256k1()
    {
        using var harness = new AzureTestHarness();

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        var algorithm = result.Assets.Single(item => item.Name == "key-ec-p256k-sign").Algorithms.Single().Algorithm;
        Assert.Equal(AlgorithmCatalog.EllipticCurve("secp256k1"), algorithm);
        Assert.Equal(256, algorithm.KeySizeBits);
    }

    [Fact]
    public async Task The_properties_are_the_state_the_vault_reported()
    {
        using var harness = new AzureTestHarness();

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        foreach (var asset in result.Assets)
        {
            var type = KeyFixtures.GetBody(asset.Name).GetProperty("key").GetProperty("kty").GetString()!;
            Assert.Equal(
                new Dictionary<string, string>
                {
                    ["azure.keyVault.enabled"] = KeyFixtures.Enabled(asset.Name) ? "true" : "false",
                    ["azure.keyVault.keyType"] = type,
                    ["azure.keyVault.hsm"] = "false",
                    ["azure.keyVault.operations"] = string.Join(',', KeyFixtures.Operations(asset.Name)),
                    ["azure.keyVault.version"] = KeyFixtures.Version(asset.Name),
                    ["azure.keyVault.created"] = KeyFixtures.Time(asset.Name, "created")!,
                    ["azure.keyVault.updated"] = KeyFixtures.Time(asset.Name, "updated")!,
                },
                asset.Properties.ToDictionary());
        }

        // A disabled key is reported like any other: what was wrapped with it earlier is still at risk.
        var disabled = result.Assets.Single(asset => asset.Name == "key-rsa2048-disabled");
        Assert.Equal("false", disabled.Properties["azure.keyVault.enabled"]);
        Assert.Equal(QuantumSafety.Vulnerable, disabled.Safety);
    }

    [Fact]
    public async Task The_times_of_a_key_that_has_them_are_written_in_utc_with_seconds()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(
            request => KeyFixtures.IsGetOf(request, "key-rsa2048-wrap"),
            _ => KeyFixtures.KeyAnswer(
                "key-rsa2048-wrap",
                "\"kty\":\"RSA\",\"key_ops\":[\"wrapKey\"],\"n\":\"" + RsaModulus(2048) + "\",\"e\":\"AQAB\"",
                "\"enabled\":true,\"nbf\":1796774400,\"exp\":1828310400,\"created\":1796877967,\"updated\":1796877968"));

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        var properties = result.Assets.Single(asset => asset.Name == "key-rsa2048-wrap").Properties;
        Assert.Equal("2026-12-09T00:00:00Z", properties["azure.keyVault.notBefore"]);
        Assert.Equal("2027-12-09T00:00:00Z", properties["azure.keyVault.expires"]);
        Assert.Equal("2026-12-10T04:46:07Z", properties["azure.keyVault.created"]);
        Assert.Equal("2026-12-10T04:46:08Z", properties["azure.keyVault.updated"]);
    }

    [Fact]
    public async Task A_key_that_backs_a_certificate_is_not_read_and_no_request_is_sent_for_it()
    {
        using var harness = new AzureTestHarness();

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        Assert.Equal(12, result.CertificateKeysSkipped);
        foreach (var name in KeyFixtures.ManagedNames())
        {
            Assert.DoesNotContain(harness.Handler.Requests, request => request.Url.AbsolutePath.Contains("/" + name, StringComparison.Ordinal));
            Assert.DoesNotContain(result.Assets, asset => asset.Name == name);
        }

        Assert.Contains("rsa2048-leaf", KeyFixtures.ManagedNames());

        // Only the list and the seven standalone keys were asked for.
        var asked = harness.Handler.Requests.Where(request => request.Authenticated && request.Url.AbsolutePath.StartsWith("/keys", StringComparison.Ordinal)).ToArray();
        Assert.Equal(8, asked.Length);
        Assert.Single(asked, IsList);
        foreach (var name in KeyFixtures.StandaloneNames())
        {
            Assert.Single(asked, request => KeyFixtures.IsGetOf(request, name));
        }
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
            Assert.Null(asset.Location.AccountId);
            Assert.Null(asset.Location.Region);
        });
    }

    [Theory]
    [InlineData("kv-qday-rbac", SkipReason.Forbidden, "ForbiddenByRbac")]
    [InlineData("kv-qday-policy", SkipReason.Forbidden, "AccessDenied")]
    [InlineData("kv-qday-firewall", SkipReason.NetworkDenied, "ForbiddenByFirewall")]
    [InlineData("kv-qday-private", SkipReason.NetworkDenied, "ForbiddenByConnection")]
    public async Task A_vault_that_refuses_access_is_skipped_as_the_keys_of_the_vault(string vaultName, SkipReason reason, string code)
    {
        using var harness = new AzureTestHarness();
        var vault = VaultOf(vaultName);

        var result = await ReadAsync(harness, vault);

        Assert.Empty(result.Assets);
        Assert.False(result.Completed);
        Assert.Equal(0, result.CertificateKeysSkipped);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal((reason, code), (skipped.Reason, skipped.ErrorCode));
        Assert.Equal(vault.ArmId, skipped.ResourceId);

        // The entry of the certificate analyzer for the same vault has the type of the vault; this one says that the keys of the vault could not be read.
        Assert.Equal("Microsoft.KeyVault/vaults/keys", skipped.ResourceType);
        Assert.Equal("azure", skipped.ProviderName);
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task The_skipped_vault_warning_says_that_the_keys_were_not_read_and_has_nothing_else_from_the_service()
    {
        using var harness = new AzureTestHarness();
        var logs = new ListLoggerFactory();

        _ = await ReadAsync(harness, VaultOf("kv-qday-rbac"), logs.CreateLogger("test"));

        var warning = Assert.Single(logs.Entries, entry => entry.Level == LogLevel.Warning);
        Assert.Equal("The keys of Key Vault kv-qday-rbac.vault.azure.net were not read completely: Forbidden (ForbiddenByRbac).", warning.Message);
        Assert.Equal(122, warning.EventId);
        Assert.False(warning.HasException);
        Assert.All(logs.Entries, entry =>
        {
            Assert.DoesNotContain("Caller", entry.Message, StringComparison.Ordinal);
            Assert.DoesNotContain("Assignment", entry.Message, StringComparison.Ordinal);
            Assert.DoesNotMatch(CertificateFixtures.Guid(), entry.Message);
            Assert.DoesNotMatch(CertificateFixtures.IpAddress(), entry.Message);
        });
    }

    [Fact]
    public async Task A_vault_whose_network_access_is_off_says_so_in_a_log_line_when_a_role_is_missing()
    {
        using var harness = new AzureTestHarness();
        var logs = new ListLoggerFactory();

        _ = await ReadAsync(harness, VaultOf("kv-qday-rbac", "Disabled"), logs.CreateLogger("test"));

        Assert.Contains(logs.Entries, entry => entry.Message.Contains("public network access disabled", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_vault_name_that_does_not_resolve_is_unreachable()
    {
        using var harness = new AzureTestHarness();

        var result = await ReadAsync(harness, VaultOf("kv-qday-missing"));

        Assert.Empty(result.Assets);
        Assert.False(result.Completed);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal((SkipReason.Unreachable, "NameResolutionError", "Microsoft.KeyVault/vaults/keys"), (skipped.Reason, skipped.ErrorCode, skipped.ResourceType));
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task Paging_follows_the_links_of_the_service()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Alias("kv-main-keys-list", "kv-main-keys-list-page1");

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        Assert.Equal(KeyFixtures.StandaloneNames(), result.Assets.Select(asset => asset.Name));
        Assert.Equal(12, result.CertificateKeysSkipped);
        Assert.True(result.Completed);
        var listed = harness.Handler.Requests.Where(IsList).Select(request => request.Url.Query).ToArray();
        for (var page = 3; page <= 8; page++)
        {
            Assert.Contains(listed, query => query.Contains("fixture-skiptoken-kv-" + page.ToString(System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal));
        }

        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task One_key_that_answers_404_is_skipped_and_the_vault_is_still_complete()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Alias("kv-main-keys-get-key-rsa2048-wrap", "kv-main-keys-get-missing");

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        Assert.Equal(6, result.Assets.Count);
        Assert.DoesNotContain(result.Assets, asset => asset.Name == "key-rsa2048-wrap");
        Assert.True(result.Completed);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal((SkipReason.NotFound, "KeyNotFound"), (skipped.Reason, skipped.ErrorCode));
        Assert.Equal("https://kv-qday-main.vault.azure.net/keys/key-rsa2048-wrap", skipped.ResourceId);
        Assert.Equal("Microsoft.KeyVault/vaults/keys", skipped.ResourceType);
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task A_forbidden_key_is_skipped_and_the_rest_of_the_vault_is_read()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(request => KeyFixtures.IsGetOf(request, "key-rsa3072-sign"), _ => CertificateFixtures.ServiceError(HttpStatusCode.Forbidden, "Forbidden"));

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        Assert.Equal(6, result.Assets.Count);
        Assert.True(result.Completed);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal((SkipReason.Forbidden, "Forbidden", "https://kv-qday-main.vault.azure.net/keys/key-rsa3072-sign"), (skipped.Reason, skipped.ErrorCode, skipped.ResourceId));
    }

    [Fact]
    public async Task A_throttled_list_skips_the_vault()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsList, _ => CertificateFixtures.ServiceError(HttpStatusCode.TooManyRequests, "TooManyRequests"));

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        Assert.Empty(result.Assets);
        Assert.False(result.Completed);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal((SkipReason.Throttled, "TooManyRequests", CertificateFixtures.MainArmId), (skipped.Reason, skipped.ErrorCode, skipped.ResourceId));
    }

    [Fact]
    public async Task A_throttled_key_stops_the_vault_and_keeps_what_was_read()
    {
        using var harness = new AzureTestHarness();
        var names = KeyFixtures.StandaloneNames();
        harness.Handler.Override(request => KeyFixtures.IsGetOf(request, names[2]), _ => CertificateFixtures.ServiceError(HttpStatusCode.TooManyRequests, "TooManyRequests"));

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        Assert.Equal(names.Take(2), result.Assets.Select(asset => asset.Name));
        Assert.False(result.Completed);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal((SkipReason.Throttled, "Microsoft.KeyVault/vaults/keys", CertificateFixtures.MainArmId), (skipped.Reason, skipped.ResourceType, skipped.ResourceId));
        Assert.DoesNotContain(harness.Handler.Requests, request => KeyFixtures.IsGetOf(request, names[3]));
    }

    [Fact]
    public async Task A_server_error_on_one_key_is_an_error_and_the_rest_is_read()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(request => KeyFixtures.IsGetOf(request, "key-ec-p256-sign"), _ => CertificateFixtures.ServiceError(HttpStatusCode.InternalServerError, "InternalServerError"));

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        Assert.Equal(6, result.Assets.Count);
        Assert.True(result.Completed);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal((SkipReason.Error, "InternalServerError"), (skipped.Reason, skipped.ErrorCode));
    }

    [Fact]
    public async Task An_answer_for_one_key_that_cannot_be_read_skips_that_key()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(request => KeyFixtures.IsGetOf(request, "key-ec-p256-sign"), _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{ this is not json"));

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        Assert.Equal(6, result.Assets.Count);
        Assert.True(result.Completed);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal((SkipReason.Error, "UnreadableResponse", "https://kv-qday-main.vault.azure.net/keys/key-ec-p256-sign"), (skipped.Reason, skipped.ErrorCode, skipped.ResourceId));
    }

    [Fact]
    public async Task A_list_that_cannot_be_read_skips_the_vault()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsList, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{ this is not json"));

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        Assert.Empty(result.Assets);
        Assert.False(result.Completed);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal((SkipReason.Error, "UnreadableResponse", CertificateFixtures.MainArmId), (skipped.Reason, skipped.ErrorCode, skipped.ResourceId));
    }

    [Fact]
    public async Task A_failure_in_the_middle_of_the_list_still_reads_the_names_collected_before_it()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Alias("kv-main-keys-list", "kv-main-keys-list-page1");
        harness.Handler.Override(
            request => IsList(request) && request.Url.Query.Contains("fixture-skiptoken-kv-5", StringComparison.Ordinal),
            _ => CertificateFixtures.ServiceError(HttpStatusCode.TooManyRequests, "TooManyRequests"));

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        // The first three pages (nine names: four keys of certificates, then the first five standalone keys) were collected and are read.
        Assert.Equal(KeyFixtures.StandaloneNames().Take(5), result.Assets.Select(asset => asset.Name));
        Assert.Equal(4, result.CertificateKeysSkipped);
        Assert.False(result.Completed);
        Assert.Equal(SkipReason.Throttled, Assert.Single(result.Skipped).Reason);
    }

    [Theory]
    [InlineData("https://evil.example/keys?api-version=2026-04-01")]
    [InlineData("https://kv-qday-rbac.vault.azure.net/keys?api-version=2026-04-01")]
    [InlineData("https://kv-qday-main.vault.azure.net/secrets?api-version=2026-04-01")]
    [InlineData("https://kv-qday-main.vault.azure.net:443/certificates?api-version=2026-04-01")]
    [InlineData("https://kv-qday-main.vault.azure.net:443/keys/key-rsa2048-wrap/versions?api-version=2026-04-01")]
    public async Task A_hostile_next_link_is_refused_by_the_guard_and_never_sent(string nextLink)
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(
            IsList,
            _ => FixtureReplayHandler.JsonResponse(
                HttpStatusCode.OK,
                "{\"value\":[{\"kid\":\"https://kv-qday-main.vault.azure.net/keys/key-rsa2048-wrap\",\"attributes\":{\"enabled\":true}}],\"nextLink\":\"" + nextLink + "\"}"));

        await Assert.ThrowsAsync<ReadOnlyGuardException>(() => ReadAsync(harness, CertificateFixtures.MainVault()));

        Assert.DoesNotContain(harness.Handler.Requests, request => request.Url.IdnHost is "evil.example" or "kv-qday-rbac.vault.azure.net" || request.Url.AbsolutePath.StartsWith("/secrets", StringComparison.Ordinal));
        Assert.DoesNotContain(harness.Handler.Requests, request => request.Url.AbsolutePath is "/certificates" or "/keys/key-rsa2048-wrap/versions");
    }

    [Fact]
    public async Task A_listed_name_that_is_not_a_valid_key_name_is_skipped_without_a_request_and_its_text_appears_nowhere()
    {
        using var harness = new AzureTestHarness();
        var logs = new ListLoggerFactory();
        var longName = new string('a', 128);
        harness.Handler.Override(IsList, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, ListOf("a.b", longName, "key-rsa2048-wrap")));

        var result = await ReadAsync(harness, CertificateFixtures.MainVault(), logs.CreateLogger("test"));

        Assert.Equal(["key-rsa2048-wrap"], result.Assets.Select(asset => asset.Name));
        Assert.True(result.Completed);
        Assert.Equal(2, result.Skipped.Count);
        Assert.All(result.Skipped, skipped =>
        {
            Assert.Equal((SkipReason.Unsupported, "InvalidKeyName"), (skipped.Reason, skipped.ErrorCode));
            Assert.Equal("https://kv-qday-main.vault.azure.net/keys", skipped.ResourceId);
            Assert.Equal("Microsoft.KeyVault/vaults/keys", skipped.ResourceType);
        });

        Assert.DoesNotContain(harness.Handler.Requests, request => request.Url.AbsolutePath.Contains("a.b", StringComparison.Ordinal) || request.Url.AbsolutePath.Contains(longName, StringComparison.Ordinal));
        Assert.Equal(1, harness.Handler.Requests.Count(request => request.Url.AbsolutePath.StartsWith("/keys/", StringComparison.Ordinal) && request.Url.AbsolutePath != "/keys/"));
        var everything = string.Join('\n', result.Skipped.Select(skipped => skipped.ToString()).Concat(result.Assets.Select(asset => asset.ToString())).Concat(logs.Entries.Select(entry => entry.Message)));
        Assert.DoesNotContain("a.b", everything, StringComparison.Ordinal);
        Assert.DoesNotContain(longName, everything, StringComparison.Ordinal);
        var debug = logs.Entries.Where(entry => entry.Level == LogLevel.Debug).Select(entry => entry.Message).ToArray();
        Assert.Equal(2, debug.Length);
        Assert.All(debug, message => Assert.Equal("Key (invalid) in Key Vault kv-qday-main.vault.azure.net was skipped: Unsupported (InvalidKeyName).", message));
    }

    [Fact]
    public async Task A_name_that_the_vault_lists_twice_in_any_casing_is_read_once()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsList, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, ListOf("key-rsa2048-wrap", "KEY-RSA2048-WRAP", "key-rsa2048-wrap")));

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        Assert.Equal(["key-rsa2048-wrap"], result.Assets.Select(asset => asset.Name));
        Assert.Equal(1, harness.Handler.Requests.Count(request => request.Authenticated && KeyFixtures.IsGetOf(request, "key-rsa2048-wrap")));
        Assert.True(result.Completed);
    }

    [Fact]
    public async Task A_list_that_links_to_itself_skips_the_vault_and_keeps_the_names_collected()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(
            IsList,
            _ => FixtureReplayHandler.JsonResponse(
                HttpStatusCode.OK,
                "{\"value\":[{\"kid\":\"https://kv-qday-main.vault.azure.net/keys/key-rsa2048-wrap\",\"attributes\":{\"enabled\":true}}],\"nextLink\":\"https://kv-qday-main.vault.azure.net:443/keys?api-version=2026-04-01&$skiptoken=again\"}"));

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        Assert.Equal(["key-rsa2048-wrap"], result.Assets.Select(asset => asset.Name));
        Assert.False(result.Completed);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal((SkipReason.Error, "RepeatedPagingLink", "Microsoft.KeyVault/vaults/keys"), (skipped.Reason, skipped.ErrorCode, skipped.ResourceType));
    }

    [Fact]
    public async Task A_list_that_is_longer_than_the_maximum_skips_the_vault()
    {
        using var harness = new AzureTestHarness();

        var result = await ReadAsync(harness, CertificateFixtures.MainVault(), maxListedKeys: 8);

        // The keys of certificates count toward the maximum, because the list has to be read for them as well: of the first eight names, four are keys of certificates.
        Assert.False(result.Completed);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal((SkipReason.Error, "ListTooLong"), (skipped.Reason, skipped.ErrorCode));
        Assert.Equal(KeyFixtures.StandaloneNames().Take(4), result.Assets.Select(asset => asset.Name));
        Assert.Equal(4, result.CertificateKeysSkipped);
    }

    [Fact]
    public void The_maximum_must_be_at_least_one_and_the_clients_must_be_given()
    {
        using var harness = new AzureTestHarness();

        Assert.Throws<ArgumentOutOfRangeException>(() => new KeyVaultKeyReader(harness.CreateClients(), 0));
        Assert.Throws<ArgumentNullException>(() => new KeyVaultKeyReader(null!));
    }

    [Fact]
    public async Task A_cancelled_token_throws_before_any_request()
    {
        using var harness = new AzureTestHarness();
        using var source = new CancellationTokenSource();
        await source.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => CreateReader(harness).ReadAsync(CertificateFixtures.MainVault(), Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance, source.Token));

        Assert.Empty(harness.Handler.Requests);
    }

    [Fact]
    public async Task Nothing_from_a_service_error_message_reaches_a_result_or_a_log_line()
    {
        using var harness = new AzureTestHarness();
        var logs = new ListLoggerFactory();
        harness.Handler.Override(request => KeyFixtures.IsGetOf(request, "key-rsa3072-sign"), _ => CertificateFixtures.ServiceError(HttpStatusCode.Forbidden, "Forbidden"));
        harness.Handler.Override(request => KeyFixtures.IsGetOf(request, "key-ec-p256-sign"), _ => CertificateFixtures.ServiceError(HttpStatusCode.InternalServerError, "InternalServerError"));

        var result = await ReadAsync(harness, CertificateFixtures.MainVault(), logs.CreateLogger("test"));

        var everything = string.Join('\n', result.Skipped.Select(skipped => skipped.ToString()).Concat(logs.Entries.Select(entry => entry.Message)));
        Assert.DoesNotContain("secret-service-message", everything, StringComparison.Ordinal);
        Assert.DoesNotMatch(CertificateFixtures.Guid(), everything);
        Assert.DoesNotMatch(CertificateFixtures.IpAddress(), everything);
        Assert.All(logs.Entries, entry => Assert.False(entry.HasException));
    }

    // The key type, the public part and what the key may do, written as the service writes them. The modulus is a made-up number of the given size.

    private static string RsaModulus(int bits)
    {
        var bytes = new byte[bits / 8];
        Array.Fill(bytes, (byte)0xAB);
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    private static string Ops(params string[] operations) => "\"key_ops\":[" + string.Join(",", operations.Select(operation => "\"" + operation + "\"")) + "]";

    private static async Task<CryptoAsset> ReadOneAsync(string publicPart, string attributes = "\"enabled\":true")
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsList, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, ListOf("key-test")));
        harness.Handler.Override(request => KeyFixtures.IsGetOf(request, "key-test"), _ => KeyFixtures.KeyAnswer("key-test", publicPart, attributes));

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        Assert.Empty(result.Skipped);
        return Assert.Single(result.Assets);
    }

    // One use per key, the most exposed: wrapping, else encryption, else signing, else an unknown role. Every operation stays in the property.
    [Theory]
    [InlineData("wrapKey", "KeyWrap")]
    [InlineData("unwrapKey", "KeyWrap")]
    [InlineData("wrapKey,unwrapKey,encrypt,decrypt", "KeyWrap")]
    [InlineData("encrypt", "Encryption")]
    [InlineData("decrypt", "Encryption")]
    [InlineData("sign", "Signature")]
    [InlineData("verify", "Signature")]
    [InlineData("encrypt,decrypt,sign,verify,wrapKey,unwrapKey", "KeyWrap")]
    [InlineData("sign,encrypt", "Encryption")]
    [InlineData("verify,unwrapKey", "KeyWrap")]
    [InlineData("import", "Unknown")]
    [InlineData("import,export,release", "Unknown")]
    [InlineData("", "Unknown")]
    public async Task The_roles_of_a_key_come_from_its_operations(string operations, string roles)
    {
        var ops = operations.Length == 0 ? Ops() : Ops(operations.Split(','));

        var asset = await ReadOneAsync("\"kty\":\"RSA\"," + ops + ",\"n\":\"" + RsaModulus(2048) + "\",\"e\":\"AQAB\"");

        Assert.Equal(roles, Assert.Single(asset.Algorithms).Role.ToString());
        Assert.Equal("RSA-2048", asset.Algorithms[0].Algorithm.Name);
        Assert.Equal(operations.Length == 0 ? null : string.Join(',', operations.Split(',').Distinct()), asset.Properties.GetValueOrDefault("azure.keyVault.operations"));
    }

    [Fact]
    public async Task A_key_without_operations_at_all_has_one_use_with_an_unknown_role()
    {
        var asset = await ReadOneAsync("\"kty\":\"RSA\",\"n\":\"" + RsaModulus(2048) + "\",\"e\":\"AQAB\"");

        Assert.Equal(AlgorithmRole.Unknown, Assert.Single(asset.Algorithms).Role);
        Assert.DoesNotContain("azure.keyVault.operations", asset.Properties.Keys);
    }

    [Theory]
    [InlineData("RSA", 2048, "RSA-2048", false)]
    [InlineData("RSA-HSM", 3072, "RSA-3072", true)]
    [InlineData("RSA-HSM", 4096, "RSA-4096", true)]
    public async Task An_RSA_key_has_the_size_of_its_modulus_and_an_HSM_key_says_so(string type, int bits, string name, bool hsm)
    {
        var asset = await ReadOneAsync("\"kty\":\"" + type + "\"," + Ops("sign") + ",\"n\":\"" + RsaModulus(bits) + "\",\"e\":\"AQAB\"");

        var use = Assert.Single(asset.Algorithms);
        Assert.Equal((name, bits, QuantumSafety.Vulnerable), (use.Algorithm.Name, use.Algorithm.KeySizeBits, use.Algorithm.Safety));
        Assert.Equal((type, hsm ? "true" : "false"), (asset.Properties["azure.keyVault.keyType"], asset.Properties["azure.keyVault.hsm"]));
    }

    [Fact]
    public async Task A_modulus_that_starts_with_a_zero_byte_is_measured_without_it()
    {
        var withZero = new byte[257];
        Array.Fill(withZero, (byte)0xCD);
        withZero[0] = 0;
        var modulus = Convert.ToBase64String(withZero).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        var asset = await ReadOneAsync("\"kty\":\"RSA\"," + Ops("sign") + ",\"n\":\"" + modulus + "\",\"e\":\"AQAB\"");

        Assert.Equal("RSA-2048", Assert.Single(asset.Algorithms).Algorithm.Name);
    }

    [Theory]
    [InlineData("EC", "P-256", "EC-P-256", false)]
    [InlineData("EC", "P-384", "EC-P-384", false)]
    [InlineData("EC", "P-521", "EC-P-521", false)]
    [InlineData("EC", "P-256K", "EC-secp256k1", false)]
    [InlineData("EC-HSM", "P-384", "EC-P-384", true)]
    public async Task An_elliptic_curve_key_has_the_algorithm_of_its_curve(string type, string curve, string name, bool hsm)
    {
        var asset = await ReadOneAsync("\"kty\":\"" + type + "\"," + Ops("sign", "verify") + ",\"crv\":\"" + curve + "\",\"x\":\"AQAB\",\"y\":\"AQAB\"");

        var use = Assert.Single(asset.Algorithms);
        Assert.Equal((name, AlgorithmFamily.EllipticCurve, QuantumSafety.Vulnerable), (use.Algorithm.Name, use.Algorithm.Family, use.Algorithm.Safety));
        Assert.Equal(hsm ? "true" : "false", asset.Properties["azure.keyVault.hsm"]);
    }

    // The curves of the certificate path name the same algorithms as the curves of the service do.
    [Theory]
    [InlineData("P-256", "P-256")]
    [InlineData("P-384", "P-384")]
    [InlineData("P-521", "P-521")]
    [InlineData("P-256K", "secp256k1")]
    public void The_catalog_names_the_curves_of_the_service_as_it_names_them_for_a_certificate(string serviceCurve, string certificateCurve) =>
        Assert.Equal(AlgorithmCatalog.EllipticCurve(certificateCurve), AlgorithmCatalog.EllipticCurve(serviceCurve));

    // A key type that QDay does not know, a key without the part that sizes it, and a type that is not plain text are algorithms that are not recognised: never safe, and reported by QDAY2003.
    [Theory]
    [InlineData("\"kty\":\"oct\"," + "\"key_ops\":[\"wrapKey\",\"unwrapKey\"]", "oct")]
    [InlineData("\"kty\":\"oct-HSM\"," + "\"key_ops\":[\"encrypt\",\"decrypt\"]", "oct-HSM")]
    [InlineData("\"kty\":\"RSA\"," + "\"key_ops\":[\"sign\"]", "RSA")]
    [InlineData("\"kty\":\"RSA\"," + "\"key_ops\":[\"sign\"],\"n\":\"\"", "RSA")]
    [InlineData("\"kty\":\"RSA-HSM\"," + "\"key_ops\":[\"sign\"],\"n\":\"AAAA\"", "RSA-HSM")]
    [InlineData("\"kty\":\"EC\"," + "\"key_ops\":[\"sign\"]", "EC")]
    [InlineData("\"kty\":\"EC-HSM\"," + "\"key_ops\":[\"sign\"],\"crv\":\"\"", "EC-HSM")]
    [InlineData("\"key_ops\":[\"sign\"]", "unknown")]
    [InlineData("\"kty\":\"1.2.840.113549.1.1.1\"," + "\"key_ops\":[\"sign\"],\"n\":\"AQAB\"", "unknown")]
    [InlineData("\"kty\":\"RSA with spaces\"," + "\"key_ops\":[\"sign\"]", "unknown")]
    [InlineData("\"kty\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"," + "\"key_ops\":[\"sign\"]", "unknown")]
    public async Task A_key_that_QDay_does_not_recognise_is_never_called_safe_and_rule_2003_reports_it(string publicPart, string expectedName)
    {
        var asset = await ReadOneAsync(publicPart);

        Assert.All(asset.Algorithms, use =>
        {
            Assert.Equal((expectedName, AlgorithmFamily.Unknown, QuantumSafety.Unknown), (use.Algorithm.Name, use.Algorithm.Family, use.Algorithm.Safety));
        });
        Assert.Equal(QuantumSafety.Unknown, asset.Safety);
        Assert.False(asset.IsQuantumSafe);
        var findings = new FindingEvaluator().Evaluate(asset);
        Assert.NotEmpty(findings);
        Assert.All(findings, finding => Assert.Equal("QDAY2003", finding.RuleId));
    }

    [Fact]
    public async Task An_unrecognised_key_that_wraps_and_signs_has_one_use_and_one_finding_for_wrapping()
    {
        var asset = await ReadOneAsync("\"kty\":\"oct\"," + Ops("wrapKey", "sign"));

        Assert.Equal(["KeyWrap"], asset.Algorithms.Select(use => use.Role.ToString()));
        Assert.Equal("wrapKey,sign", asset.Properties["azure.keyVault.operations"]);
        var finding = Assert.Single(new FindingEvaluator().Evaluate(asset));
        Assert.Equal((ExposureType.Confidentiality, "QDAY2003"), (finding.Exposure, finding.RuleId));
    }

    [Fact]
    public async Task Operations_and_a_key_type_that_are_not_plain_text_are_left_out_of_the_properties()
    {
        var asset = await ReadOneAsync("\"kty\":\"RSA\",\"key_ops\":[\"sign\",\"evil op\",\"" + new string('x', 40) + "\",\"sign\"],\"n\":\"" + RsaModulus(2048) + "\",\"e\":\"AQAB\"");

        Assert.Equal("sign", asset.Properties["azure.keyVault.operations"]);
        Assert.Equal(AlgorithmRole.Signature, Assert.Single(asset.Algorithms).Role);
    }

    [Theory]
    [InlineData("short")]
    [InlineData("0123456789abcdef0123456789abcdeg")]
    [InlineData("0123456789abcdef0123456789abcdef0")]
    public async Task A_version_that_is_not_32_hex_digits_is_left_out_of_the_properties(string version)
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsList, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, ListOf("key-test")));
        harness.Handler.Override(
            request => KeyFixtures.IsGetOf(request, "key-test"),
            _ => FixtureReplayHandler.JsonResponse(
                HttpStatusCode.OK,
                "{\"key\":{\"kid\":\"https://kv-qday-main.vault.azure.net/keys/key-test/" + version + "\",\"kty\":\"RSA\"," + Ops("sign") + ",\"n\":\"" + RsaModulus(2048) + "\",\"e\":\"AQAB\"},\"attributes\":{\"enabled\":true}}"));

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        var asset = Assert.Single(result.Assets);
        Assert.DoesNotContain("azure.keyVault.version", asset.Properties.Keys);
        Assert.Equal("true", asset.Properties["azure.keyVault.enabled"]);
    }

    [Fact]
    public async Task A_key_that_answers_without_any_key_material_is_skipped()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsList, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, ListOf("key-test", "key-rsa2048-wrap")));
        harness.Handler.Override(request => KeyFixtures.IsGetOf(request, "key-test"), _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{\"attributes\":{\"enabled\":true}}"));

        var result = await ReadAsync(harness, CertificateFixtures.MainVault());

        Assert.Equal(["key-rsa2048-wrap"], result.Assets.Select(asset => asset.Name));
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal((SkipReason.Unsupported, "NoKeyContent", "https://kv-qday-main.vault.azure.net/keys/key-test"), (skipped.Reason, skipped.ErrorCode, skipped.ResourceId));
    }
}

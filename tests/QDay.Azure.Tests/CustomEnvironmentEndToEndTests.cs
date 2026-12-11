// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net;

namespace QDay.Azure.Tests;

/// <summary>
/// One scanner with an environment of the caller's own, run through the replay handler. Nothing here is recorded: the answers are given by overrides, under
/// <c>contoso.example</c> names, and the handler never touches the network.
/// </summary>
public class CustomEnvironmentEndToEndTests
{
    private const string Subscription = "00000000-0000-0000-0000-000000000001";
    private const string Tenant = "00000000-0000-0000-0000-000000000002";
    private const string ArmHost = "management.contoso.example";
    private const string VaultHost = "kv-qday-custom-a.vault.contoso.example";

    private static string Row(string name, string vaultUri) =>
        $$"""
        {"id":"/subscriptions/{{Subscription}}/resourceGroups/rg-qday/providers/Microsoft.KeyVault/vaults/{{name}}","name":"{{name}}","location":"westus","resourceGroup":"rg-qday","subscriptionId":"{{Subscription}}","tenantId":"{{Tenant}}","vaultUri":"{{vaultUri}}","enableRbacAuthorization":1,"publicNetworkAccess":"Enabled","networkDefaultAction":"Allow"}
        """;

    // Answers what a scanner of the custom environment asks: the tenants, the Resource Graph query and the vault under vault.contoso.example.
    private static void ServeCustomEnvironment(AzureTestHarness harness, params string[] rows)
    {
        harness.Handler.Override(
            request => request.Url.IdnHost == ArmHost && request.Method == "GET" && request.Url.AbsolutePath == "/tenants",
            _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, $$"""{"value":[{"id":"/tenants/{{Tenant}}","tenantId":"{{Tenant}}","tenantCategory":"Home"}]}"""));
        harness.Handler.Override(
            request => request.Url.IdnHost == ArmHost && request.Method == "POST" && request.Url.AbsolutePath == "/providers/Microsoft.ResourceGraph/resources",
            _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, $$"""{"totalRecords":{{rows.Length}},"count":{{rows.Length}},"resultTruncated":"false","data":[{{string.Join(",", rows)}}]}"""));
        harness.Handler.Override(
            request => request.Url.IdnHost == VaultHost,
            request => request.Authenticated
                ? FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, """{"value":[]}""")
                : Challenge());
    }

    private static HttpResponseMessage Challenge()
    {
        var response = FixtureReplayHandler.JsonResponse(HttpStatusCode.Unauthorized, """{"error":{"code":"Unauthorized","message":"AKV10000: Request is missing a Bearer or PoP token."}}""");
        response.Headers.TryAddWithoutValidation("WWW-Authenticate", $"Bearer authorization=\"https://login.contoso.example/{Tenant}\", resource=\"https://vault.contoso.example\"");
        return response;
    }

    [Fact]
    public async Task A_scanner_of_the_custom_environment_lists_and_reads_under_its_own_hosts_and_asks_the_credential_for_exactly_its_two_scopes()
    {
        using var harness = new AzureTestHarness();
        ServeCustomEnvironment(harness, Row("kv-qday-custom-a", "https://" + VaultHost + "/"));
        var scanner = harness.CreateScanner(TestEnvironments.Custom, configureOptions: options => options.KeyVaultDnsSuffix = TestEnvironments.CustomSuffix);

        var vaults = await scanner.GetKeyVaultsAsync(Subscription, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken);
        var vault = Assert.Single(vaults);
        var scan = await scanner.GetCertificatesAsync(vault, TestContext.Current.CancellationToken);

        Assert.Equal("kv-qday-custom-a", vault.Name);
        Assert.Equal(new Uri("https://" + VaultHost + "/"), vault.VaultUri);
        Assert.True(scan.IsComplete);
        Assert.Empty(scan.Certificates);
        Assert.Empty(scan.Skipped);

        // The Resource Manager requests went to the custom host, the vault requests to the vault, and nothing went anywhere else.
        var requests = harness.Handler.Requests;
        Assert.Contains(requests, request => request.Url.IdnHost == ArmHost && request.Method == "GET" && request.Url.AbsolutePath == "/tenants");
        Assert.Contains(requests, request => request.Url.IdnHost == ArmHost && request.Method == "POST");
        Assert.Contains(requests, request => request.Url.IdnHost == VaultHost && request.Authenticated && request.Url.AbsolutePath == "/certificates");
        Assert.All(requests, request => Assert.True(request.Url.IdnHost is ArmHost or VaultHost, request.Url.IdnHost));
        Assert.DoesNotContain(requests, request => request.Url.IdnHost.Contains("azure", StringComparison.Ordinal));

        // The credential was asked for exactly the Resource Manager scope of the custom environment and the Key Vault scope of its suffix.
        Assert.Equal(["https://management.contoso.example/.default", "https://vault.contoso.example/.default"], harness.Credential.Scopes);
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task A_row_whose_vault_uri_is_under_another_suffix_gives_a_vault_without_a_uri_that_is_never_contacted()
    {
        using var harness = new AzureTestHarness();
        ServeCustomEnvironment(
            harness,
            Row("kv-qday-custom-a", "https://" + VaultHost + "/"),
            Row("kv-qday-elsewhere", "https://kv-qday-elsewhere.vault.azure.net/"),
            Row("kv-qday-evil", "https://kv-qday-evil.vault.contoso.example.evil.example/"));
        var scanner = harness.CreateScanner(TestEnvironments.Custom, configureOptions: options => options.KeyVaultDnsSuffix = TestEnvironments.CustomSuffix);

        var vaults = await scanner.GetKeyVaultsAsync(Subscription, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken);

        Assert.Equal(["kv-qday-custom-a", "kv-qday-elsewhere", "kv-qday-evil"], vaults.Select(v => v.Name));
        Assert.NotNull(vaults[0].VaultUri);
        Assert.Null(vaults[1].VaultUri);
        Assert.Null(vaults[2].VaultUri);

        var scan = await scanner.GetCertificatesAsync(vaults[1], TestContext.Current.CancellationToken);

        Assert.False(scan.IsComplete);
        Assert.Equal("InvalidVaultUri", Assert.Single(scan.Skipped).ErrorCode);
        Assert.DoesNotContain(harness.Handler.Requests, request => request.Url.IdnHost != ArmHost);
        Assert.Equal(["https://management.contoso.example/.default"], harness.Credential.Scopes);
    }

    [Fact]
    public async Task A_row_whose_vault_uri_is_under_the_custom_suffix_gives_no_uri_under_the_public_cloud()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(
            request => request.Url.IdnHost == "management.azure.com" && request.Method == "POST" && request.Url.AbsolutePath == "/providers/Microsoft.ResourceGraph/resources",
            _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, $$"""{"totalRecords":1,"count":1,"resultTruncated":"false","data":[{{Row("kv-qday-custom-a", "https://" + VaultHost + "/")}}]}"""));
        var scanner = harness.CreateScanner();

        var vault = Assert.Single(await scanner.GetKeyVaultsAsync(Subscription, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken));
        var scan = await scanner.GetCertificatesAsync(vault, TestContext.Current.CancellationToken);

        Assert.Null(vault.VaultUri);
        Assert.False(scan.IsComplete);
        Assert.DoesNotContain(harness.Handler.Requests, request => request.Url.IdnHost == VaultHost);
    }

    [Fact]
    public async Task The_provider_of_the_custom_environment_reads_a_vault_target_under_its_suffix()
    {
        using var harness = new AzureTestHarness();
        ServeCustomEnvironment(harness);
        var provider = harness.CreateProvider(
            TestEnvironments.Custom,
            configureOptions: options =>
            {
                options.KeyVaultDnsSuffix = TestEnvironments.CustomSuffix;
                options.Targets.Add(AzureScanTarget.KeyVault(new Uri("https://" + VaultHost + "/")));
            });

        var result = await harness.RunAsync(provider, cancellationToken: TestContext.Current.CancellationToken);

        Assert.Empty(result.Skipped);
        Assert.Contains(harness.Handler.Requests, request => request.Url.IdnHost == VaultHost && request.Authenticated);
        Assert.Equal(["https://vault.contoso.example/.default"], harness.Credential.Scopes);
        Assert.All(harness.Handler.Requests, request => Assert.Equal(VaultHost, request.Url.IdnHost));
        harness.AssertNoUnmatched();
    }

}

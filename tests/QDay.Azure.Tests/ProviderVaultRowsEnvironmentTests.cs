// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net;

using Azure.ResourceManager;

using QDay.Core.Model;
using QDay.Core.Scanning;

using static QDay.Azure.Tests.EngineTestHelpers;

namespace QDay.Azure.Tests;

/// <summary>
/// The provider run through the <see cref="ScanEngine"/>, when the Resource Graph rows carry vault URIs under the vault suffix of an environment other than the public cloud:
/// a custom suffix, the US Government suffix and the China suffix. The vault is read and nothing is skipped. Nothing here is recorded: the Resource Manager and the vault
/// are answered by overrides, and the certificates are the ones recorded for <c>kv-qday-main</c> with the host replaced.
/// </summary>
public class ProviderVaultRowsEnvironmentTests
{
    private const string MainHostText = "kv-qday-main.vault.azure.net";

    private static string Body(string fixture, string host) =>
        FixtureJson.Root(fixture).GetProperty("response").GetProperty("body").GetRawText().Replace(MainHostText, host, StringComparison.Ordinal);

    // Answers what the provider asks for a subscription target: the subscription, the tenants, the Resource Graph query, and the vault with the twelve recorded certificates and the recorded keys.
    private static void Serve(AzureTestHarness harness, string armHost, string vaultHost, string vaultSuffix)
    {
        harness.Handler.Override(
            request => request.Url.IdnHost == armHost && IsSubscriptionGet(request, Subscription),
            _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, FixtureJson.Root("arm-subscription").GetProperty("response").GetProperty("body").GetRawText()));
        harness.Handler.Override(
            request => request.Url.IdnHost == armHost && IsTenantList(request),
            _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, FixtureJson.Root("arm-tenants").GetProperty("response").GetProperty("body").GetRawText()));
        harness.Handler.Override(
            request => request.Url.IdnHost == armHost && IsVaultQuery(request),
            _ => GraphAnswer([VaultRow(vaultHost[..vaultHost.IndexOf('.', StringComparison.Ordinal)], "https://" + vaultHost + "/")]));
        harness.Handler.Override(
            request => request.Url.IdnHost == vaultHost,
            request =>
            {
                if (!request.Authenticated)
                {
                    return Challenge("resource=\"https://" + vaultSuffix + "\"");
                }

                // The key client asks for /keys/ and /keys/{name}/, the certificate client for /certificates and /certificates/{name}.
                var path = request.Url.AbsolutePath;
                var fixture = path switch
                {
                    "/certificates" => "kv-main-list",
                    "/keys/" => "kv-main-keys-list",
                    _ when path.StartsWith("/keys/", StringComparison.Ordinal) => "kv-main-keys-get-" + path.Trim('/')["keys/".Length..],
                    _ => "kv-main-get-" + path[(path.LastIndexOf('/') + 1)..],
                };
                return FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, Body(fixture, vaultHost));
            });
    }

    private static async Task AssertVaultIsReadAsync(ArmEnvironment environment, string suffix, string? kvSuffix, string armHost, string vaultName)
    {
        using var harness = new AzureTestHarness();
        var vaultHost = vaultName + "." + suffix;
        Serve(harness, armHost, vaultHost, suffix);
        var provider = harness.CreateProvider(
            environment,
            configureOptions: options =>
            {
                options.KeyVaultDnsSuffix = kvSuffix;
                options.Targets.Add(AzureScanTarget.Subscription(Subscription));
            });

        var result = await harness.RunAsync(provider, cancellationToken: TestContext.Current.CancellationToken);

        // The vault was read: its twelve certificates and its seven standalone keys are in the result, and nothing was skipped.
        Assert.Equal(CertificateFixtures.MainNames().Count + KeyFixtures.StandaloneNames().Count, result.Assets.Count);
        Assert.Equal(CertificateFixtures.MainNames().Order(StringComparer.Ordinal), result.Assets.Where(asset => asset.Kind == CryptoAssetKind.Certificate).Select(asset => asset.Name).Order(StringComparer.Ordinal));
        Assert.Equal(KeyFixtures.StandaloneNames().Order(StringComparer.Ordinal), result.Assets.Where(asset => asset.Kind == CryptoAssetKind.Key).Select(asset => asset.Name).Order(StringComparer.Ordinal));
        Assert.Empty(result.Skipped);
        Assert.Equal(2, result.Scopes.Count);
        Assert.All(result.Scopes, outcome => Assert.Equal((1, 0), (outcome.ResourcesExamined, outcome.ResourcesSkipped)));
        Assert.Contains(harness.Handler.Requests, request => request.Url.IdnHost == vaultHost && request.Authenticated && request.Url.AbsolutePath == "/certificates");
        Assert.Contains(harness.Handler.Requests, request => request.Url.IdnHost == vaultHost && request.Authenticated && request.Url.AbsolutePath == "/keys/");
        Assert.All(harness.Handler.Requests, request => Assert.True(request.Url.IdnHost == armHost || request.Url.IdnHost == vaultHost, request.Url.IdnHost));
    }

    [Fact]
    public Task Rows_under_a_custom_suffix_are_read_by_a_provider_of_the_custom_environment() =>
        AssertVaultIsReadAsync(TestEnvironments.Custom, TestEnvironments.CustomSuffix, TestEnvironments.CustomSuffix, TestEnvironments.CustomHost, "kv-qday-rows-custom");

    [Fact]
    public Task Rows_under_the_us_government_suffix_are_read_by_a_provider_of_that_environment() =>
        AssertVaultIsReadAsync(ArmEnvironment.AzureGovernment, "vault.usgovcloudapi.net", null, "management.usgovcloudapi.net", "kv-qday-rows-usgov");

    [Fact]
    public Task Rows_under_the_china_suffix_are_read_by_a_provider_of_that_environment() =>
        AssertVaultIsReadAsync(ArmEnvironment.AzureChina, "vault.azure.cn", null, "management.chinacloudapi.cn", "kv-qday-rows-china");
}

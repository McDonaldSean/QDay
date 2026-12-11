// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Azure.Tests;

/// <summary>
/// Section 19.5: how often the credential is asked for a token over a full walk of the five recorded vaults. Each client has a pipeline of its own, and
/// without a shared cache every vault client would ask for the Key Vault token again.
/// </summary>
public class TokenCountTests
{
    private const string KeyVaultScope = "https://vault.azure.net/.default";
    private const string ResourceManagerScope = "https://management.azure.com//.default";

    // A clock of the scoring that is far from the real time. The fake credential issues tokens that last an hour from the real time, so a cache that read this clock would think
    // every token expired and ask again each time, and the counts below would not be 1.
    private static readonly FixedTimeProvider FarFuture = new(new DateTimeOffset(2099, 1, 1, 0, 0, 0, TimeSpan.Zero));

    private static int Count(AzureTestHarness harness, string scope) =>
        harness.Credential.Requests.Count(request => request.Scopes.Length == 1 && request.Scopes[0] == scope);

    [Fact]
    public async Task Reading_the_five_recorded_vaults_through_one_scanner_asks_for_one_Key_Vault_token_and_one_Resource_Manager_token()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner(clock: FarFuture);

        var vaults = await scanner.GetKeyVaultsAsync(CertificateFixtures.SubscriptionId, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken);
        foreach (var vault in vaults)
        {
            await scanner.GetVulnerableCertificatesAsync(vault, cancellationToken: TestContext.Current.CancellationToken);
        }

        Assert.Equal(5, vaults.Count);
        Assert.Equal((1, 1), (Count(harness, KeyVaultScope), Count(harness, ResourceManagerScope)));
        Assert.Equal(2, harness.Credential.Requests.Count);
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task A_full_engine_scan_through_the_provider_asks_for_one_Key_Vault_token_and_one_Resource_Manager_token()
    {
        using var harness = new AzureTestHarness();
        var provider = harness.CreateProvider();

        await harness.RunAsync(provider, FarFuture, cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal((1, 1), (Count(harness, KeyVaultScope), Count(harness, ResourceManagerScope)));
        Assert.Equal(2, harness.Credential.Requests.Count);
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Azure.Tests;

/// <summary>Section 17.9 gaps of the scanner: the scope ID of a vault that was built by hand, and the check of the cloud at the call.</summary>
public class AzureKeyVaultScannerArgumentTests
{
    [Fact]
    public async Task The_scope_ID_is_in_lower_case_for_a_vault_that_was_built_by_hand_with_an_upper_case_subscription_ID()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();
        var vault = new AzureKeyVault
        {
            Name = "kv-qday-main",
            VaultUri = CertificateFixtures.MainVaultUri,
            SubscriptionId = "ABCDEF01-ABCD-ABCD-ABCD-ABCDEF012345",
        };

        var scan = await scanner.GetVulnerableCertificatesAsync(vault, cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(12, scan.Certificates.Count);
        Assert.All(scan.Certificates, certificate => Assert.Equal("/subscriptions/abcdef01-abcd-abcd-abcd-abcdef012345", certificate.Asset.Location.ScopeId));
    }

    [Fact]
    public void A_vault_URI_of_another_cloud_throws_at_the_call_without_awaiting_and_sends_nothing()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();
        var vault = new AzureKeyVault { Name = "kv-qday-main", VaultUri = new Uri("https://kv-qday-main.vault.usgovcloudapi.net/") };

        // No await: the exception comes from the call itself, not from the task it returns.
        var byVault = Record.Exception(() => { _ = scanner.GetVulnerableCertificatesAsync(vault, cancellationToken: TestContext.Current.CancellationToken); });
        var byUri = Record.Exception(() => { _ = scanner.GetVulnerableCertificatesAsync(new Uri("https://kv-qday-main.vault.azure.cn/"), cancellationToken: TestContext.Current.CancellationToken); });

        Assert.IsType<ArgumentException>(byVault);
        Assert.IsType<ArgumentException>(byUri);

        Assert.Empty(harness.Handler.Requests);
        Assert.Empty(harness.Credential.Requests);
    }
}

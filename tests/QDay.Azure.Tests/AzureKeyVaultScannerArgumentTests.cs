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
            SubscriptionId = "00000000-0000-0000-0000-0000000000AB",
        };

        var scan = await scanner.GetVulnerableCertificatesAsync(vault, cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(12, scan.Certificates.Count);
        Assert.All(scan.Certificates, certificate => Assert.Equal("/subscriptions/00000000-0000-0000-0000-0000000000ab", certificate.Asset.Location.ScopeId));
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

    [Fact]
    public void A_vault_URI_that_is_not_under_the_suffix_of_the_environment_throws_at_the_call_and_sends_nothing()
    {
        using var harness = new AzureTestHarness();
        var custom = harness.CreateScanner(TestEnvironments.Custom, configureOptions: options => options.KeyVaultDnsSuffix = TestEnvironments.CustomSuffix);
        var publicScanner = harness.CreateScanner();

        var calls = new Action[]
        {
            () => _ = custom.GetVulnerableCertificatesAsync(new Uri("https://kv-qday-main.vault.azure.net/"), cancellationToken: TestContext.Current.CancellationToken),
            () => _ = custom.GetVulnerableCertificatesAsync(AzureKeyVault.FromUri(new Uri("https://kv-qday-main.vault.azure.net/")), cancellationToken: TestContext.Current.CancellationToken),
            () => _ = custom.GetCertificatesAsync(new Uri("https://kv-qday-main.vault.azure.net/"), TestContext.Current.CancellationToken),
            () => _ = custom.GetCertificatesAsync(AzureKeyVault.FromUri(new Uri("https://kv-qday-main.vault.azure.net/")), TestContext.Current.CancellationToken),
            () => _ = custom.GetCertificatesAsync(new Uri("https://kv-qday-main.vault.evil.example/"), TestContext.Current.CancellationToken),
            () => _ = publicScanner.GetVulnerableCertificatesAsync(new Uri("https://kv-qday-main.vault.contoso.example/"), cancellationToken: TestContext.Current.CancellationToken),
            () => _ = publicScanner.GetCertificatesAsync(AzureKeyVault.FromUri(new Uri("https://kv-qday-main.vault.contoso.example/")), TestContext.Current.CancellationToken),
            () => _ = publicScanner.GetCertificatesAsync(new Uri("https://kv-qday-main.vault.contoso.example/"), TestContext.Current.CancellationToken),
            () => _ = custom.GetKeysAsync(new Uri("https://kv-qday-main.vault.azure.net/"), TestContext.Current.CancellationToken),
            () => _ = custom.GetKeysAsync(AzureKeyVault.FromUri(new Uri("https://kv-qday-main.vault.azure.net/")), TestContext.Current.CancellationToken),
            () => _ = publicScanner.GetKeysAsync(new Uri("https://kv-qday-main.vault.contoso.example/"), TestContext.Current.CancellationToken),
            () => _ = publicScanner.GetKeysAsync(new Uri("https://kv-qday-main.vault.azure.cn/"), TestContext.Current.CancellationToken),
        };

        foreach (var call in calls)
        {
            Assert.IsType<ArgumentException>(Record.Exception(call));
        }

        Assert.Empty(harness.Handler.Requests);
        Assert.Empty(harness.Credential.Requests);
    }

    [Fact]
    public async Task A_vault_URI_under_the_suffix_of_the_environment_passes_the_check_at_the_call()
    {
        using var harness = new AzureTestHarness();
        var custom = harness.CreateScanner(TestEnvironments.Custom, configureOptions: options => options.KeyVaultDnsSuffix = TestEnvironments.CustomSuffix);
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();

        // The call is accepted, and the cancelled token stops the read before anything is sent.
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => custom.GetCertificatesAsync(new Uri("https://kv-qday-main.vault.contoso.example/"), cancelled.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => custom.GetVulnerableCertificatesAsync(new Uri("https://kv-qday-main.vault.contoso.example/"), cancellationToken: cancelled.Token));

        Assert.Empty(harness.Handler.Requests);
    }
}

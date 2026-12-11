// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Algorithms;
using QDay.Core.Model;
using QDay.Core.Scoring;

namespace QDay.Azure.Tests;

/// <summary>The scanner method that reads the keys of one vault: the verdict of each key, the order, and what is left out.</summary>
public class KeyVaultKeyScannerTests
{
    // The recorded standalone keys by score then name. A key that wraps or signs with RSA or an elliptic curve is a finding of its own; the score is the one of the finding with the highest score.
    private static readonly string[] AllStandalone =
    [
        "key-ec-p256-sign", "key-ec-p256k-sign", "key-ec-p521-sign", "key-rsa2048-disabled",
        "key-rsa2048-wrap", "key-rsa3072-sign", "key-rsa4096-all",
    ];

    [Fact]
    public async Task The_main_vault_gives_its_seven_standalone_keys_each_with_a_verdict_and_leaves_out_the_keys_of_certificates()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();
        var vaults = await scanner.GetKeyVaultsAsync(CertificateFixtures.SubscriptionId, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken);
        var vault = vaults.Single(item => item.Name == "kv-qday-main");

        var scan = await scanner.GetKeysAsync(vault, TestContext.Current.CancellationToken);

        Assert.True(scan.IsComplete);
        Assert.Equal(vault, scan.Vault);
        Assert.Equal(7, scan.KeysExamined);
        Assert.Equal(12, scan.CertificateKeysSkipped);
        Assert.Empty(scan.Skipped);
        Assert.Equal(AllStandalone.Order(StringComparer.Ordinal), scan.Keys.Select(key => key.Asset.Name).Order(StringComparer.Ordinal));
        Assert.All(scan.Keys, key =>
        {
            Assert.Equal(QuantumSafety.Vulnerable, key.Safety);
            Assert.False(key.IsQuantumSafe);
            Assert.NotEmpty(key.Findings);
            Assert.Equal(key.Findings[0].Score, key.Score);
            Assert.Equal(key.Findings.Max(finding => finding.Priority), key.Priority);
            Assert.Equal(key.Findings.OrderByDescending(finding => finding.Score).ThenBy(finding => finding.RuleId, StringComparer.Ordinal), key.Findings);
            Assert.Equal(CertificateFixtures.MainArmId, key.Asset.Location.ParentResourceId);
        });
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task The_keys_are_ordered_by_score_then_name()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();

        var scan = await scanner.GetKeysAsync(CertificateFixtures.MainVaultUri, TestContext.Current.CancellationToken);

        var expected = scan.Keys.OrderByDescending(key => key.Score).ThenBy(key => key.Asset.Name, StringComparer.Ordinal).Select(key => key.Asset.Name);
        Assert.Equal(expected, scan.Keys.Select(key => key.Asset.Name));
        Assert.Equal(7, scan.Keys.Count);
    }

    [Fact]
    public async Task A_key_that_wraps_and_signs_has_one_confidentiality_finding_of_70_and_a_signing_key_one_authentication_finding()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();

        var scan = await scanner.GetKeysAsync(CertificateFixtures.MainVaultUri, TestContext.Current.CancellationToken);

        var all = scan.Keys.Single(key => key.Asset.Name == "key-rsa4096-all");
        var allFinding = Assert.Single(all.Findings);
        Assert.Equal((ExposureType.Confidentiality, 70), (allFinding.Exposure, allFinding.Score));
        Assert.Equal(AlgorithmRole.KeyWrap, Assert.Single(all.Asset.Algorithms).Role);
        Assert.Equal((70, FindingPriority.High), (all.Score, all.Priority));
        Assert.Contains("sign", all.Asset.Properties["azure.keyVault.operations"], StringComparison.Ordinal);
        var wrap = scan.Keys.Single(key => key.Asset.Name == "key-rsa2048-wrap");
        Assert.Equal(ExposureType.Confidentiality, Assert.Single(wrap.Findings).Exposure);
        var sign = scan.Keys.Single(key => key.Asset.Name == "key-ec-p256-sign");
        Assert.Equal(ExposureType.Authentication, Assert.Single(sign.Findings).Exposure);
    }

    [Fact]
    public async Task A_vulnerable_key_that_wraps_scores_70_and_one_that_only_signs_scores_50_as_docs_scoring_says()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();

        var scan = await scanner.GetKeysAsync(CertificateFixtures.MainVaultUri, TestContext.Current.CancellationToken);

        var wrap = scan.Keys.Single(key => key.Asset.Name == "key-rsa2048-wrap");
        var sign = scan.Keys.Single(key => key.Asset.Name == "key-rsa3072-sign");
        Assert.Equal((70, FindingPriority.High), (wrap.Score, wrap.Priority));
        Assert.Equal((50, FindingPriority.Medium), (sign.Score, sign.Priority));
        Assert.Equal(scan.Keys.OrderByDescending(key => key.Score).First().Asset.Name, scan.Keys[0].Asset.Name);
    }

    [Fact]
    public async Task Reading_by_the_vault_and_reading_by_its_URI_give_the_same_keys()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();

        var byUri = await scanner.GetKeysAsync(CertificateFixtures.MainVaultUri, TestContext.Current.CancellationToken);
        var byVault = await scanner.GetKeysAsync(AzureKeyVault.FromUri(CertificateFixtures.MainVaultUri), TestContext.Current.CancellationToken);

        Assert.Equal(byUri.Keys.Select(key => key.Asset.Name), byVault.Keys.Select(key => key.Asset.Name));
        Assert.Equal(byUri.KeysExamined, byVault.KeysExamined);
        Assert.Equal(byUri.CertificateKeysSkipped, byVault.CertificateKeysSkipped);
        Assert.Equal(byUri.IsComplete, byVault.IsComplete);
    }

    [Fact]
    public async Task Reading_by_URI_sends_nothing_to_resource_manager()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();

        _ = await scanner.GetKeysAsync(CertificateFixtures.MainVaultUri, TestContext.Current.CancellationToken);

        Assert.DoesNotContain(harness.Handler.Requests, request => request.Url.IdnHost == "management.azure.com");
        Assert.All(harness.Handler.Requests, request => Assert.Equal("GET", request.Method));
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
        var vaults = await scanner.GetKeyVaultsAsync(CertificateFixtures.SubscriptionId, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken);

        var scan = await scanner.GetKeysAsync(vaults.Single(item => item.Name == name), TestContext.Current.CancellationToken);

        Assert.False(scan.IsComplete);
        Assert.Equal(0, scan.KeysExamined);
        Assert.Empty(scan.Keys);
        var skipped = Assert.Single(scan.Skipped);
        Assert.Equal((reason, code, "Microsoft.KeyVault/vaults/keys"), (skipped.Reason, skipped.ErrorCode, skipped.ResourceType));
    }

    [Fact]
    public async Task A_vault_without_a_URI_is_not_complete_and_is_skipped_without_a_request()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();
        var vault = new AzureKeyVault { Name = "kv-qday-main", SubscriptionId = CertificateFixtures.SubscriptionId };

        var scan = await scanner.GetKeysAsync(vault, TestContext.Current.CancellationToken);

        Assert.False(scan.IsComplete);
        var skipped = Assert.Single(scan.Skipped);
        Assert.Equal((SkipReason.Unsupported, "InvalidVaultUri", "Microsoft.KeyVault/vaults/keys"), (skipped.Reason, skipped.ErrorCode, skipped.ResourceType));
        Assert.Empty(harness.Handler.Requests);
    }

    [Fact]
    public async Task The_arguments_are_checked()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();

        await Assert.ThrowsAsync<ArgumentNullException>(() => scanner.GetKeysAsync((AzureKeyVault)null!, TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<ArgumentNullException>(() => scanner.GetKeysAsync((Uri)null!, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_cancelled_token_throws()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();
        using var source = new CancellationTokenSource();
        await source.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => scanner.GetKeysAsync(CertificateFixtures.MainVaultUri, source.Token));
    }
}

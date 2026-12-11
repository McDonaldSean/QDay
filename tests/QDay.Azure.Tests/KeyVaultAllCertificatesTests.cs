// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net;

using QDay.Azure.Internal;
using QDay.Core.Algorithms;
using QDay.Core.Model;

namespace QDay.Azure.Tests;

/// <summary>
/// <see cref="AzureKeyVaultScanner.GetCertificatesAsync(AzureKeyVault, CancellationToken)"/>: every certificate of a vault with its verdict, and the shortcut that leaves out
/// the certificates without a finding. A vault that the recorded fixtures do not have is served through an override, on a vault host of its own: the Key Vault client
/// keeps the challenge it got for the whole process, so a host that two tests share would make them depend on the order they ran in.
/// </summary>
public class KeyVaultAllCertificatesTests
{
    private const string Tenant = "22222222-2222-2222-2222-222222222222";

    private static readonly CancellationToken Token = TestContext.Current.CancellationToken;

    // One certificate of a served vault: its name and what the vault answers when it is read.
    private sealed record Entry(string Name, Func<HttpResponseMessage> Answer);

    private static Entry Certificate(string host, string name, byte[] cer) => new(
        name,
        () => FixtureReplayHandler.JsonResponse(
            HttpStatusCode.OK,
            "{\"id\":\"https://" + host + "/certificates/" + name + "/00000000000000000000000000000009\",\"cer\":\"" + Convert.ToBase64String(cer) + "\",\"attributes\":{\"enabled\":true}}"));

    private static Entry Synthetic(string host, string name, string publicKeyOid, string signatureOid, bool isCertificateAuthority = false) =>
        Certificate(host, name, SyntheticCertificates.Create(name, publicKeyOid, signatureOid, isCertificateAuthority));

    // The vault answers a request without a token with a challenge, as the real one does, and a request with a token with the list or the certificate.
    private static void Serve(AzureTestHarness harness, string host, params Entry[] entries)
    {
        harness.Handler.Override(
            request => request.Url.IdnHost == host && !request.Authenticated,
            _ =>
            {
                var response = FixtureReplayHandler.JsonResponse(HttpStatusCode.Unauthorized, "{\"error\":{\"code\":\"Unauthorized\",\"message\":\"AKV10000: Request is missing a Bearer or PoP token.\"}}");
                response.Headers.TryAddWithoutValidation("WWW-Authenticate", "Bearer authorization=\"https://login.microsoftonline.com/" + Tenant + "\", resource=\"https://vault.azure.net\"");
                return response;
            });

        foreach (var entry in entries)
        {
            harness.Handler.Override(
                request => request.Method == "GET" && request.Url.IdnHost == host && request.Url.AbsolutePath == "/certificates/" + entry.Name,
                _ => entry.Answer());
        }

        var list = "{\"value\":[" + string.Join(",", entries.Select(entry => "{\"id\":\"https://" + host + "/certificates/" + entry.Name + "\",\"attributes\":{\"enabled\":true}}")) + "]}";
        harness.Handler.Override(request => CertificateFixtures.IsListOf(request, host), _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, list));
    }

    // The vault of the second part of the tests. The tables have no hybrid key or signature algorithm for a certificate, so it holds none.
    // The names are not in the order of the result: it is by score, then by name.
    private static Entry[] MixedVault(string host) =>
    [
        Synthetic(host, "unknown-key", SyntheticCertificates.NotInTheTables, SyntheticCertificates.MlDsa65),
        Synthetic(host, "pq-safe-b", SyntheticCertificates.MlDsa65, SyntheticCertificates.MlDsa65),
        Certificate(host, "rsa2048-leaf", CertificateFixtures.Cer("rsa2048-leaf")),
        Synthetic(host, "pq-key-rsa-signature", SyntheticCertificates.MlDsa65, SyntheticCertificates.Sha256WithRsa, isCertificateAuthority: true),
        Synthetic(host, "pq-safe-a", SyntheticCertificates.MlDsa65, SyntheticCertificates.MlDsa65),
    ];

    private static readonly (string Name, QuantumSafety Safety, bool IsQuantumSafe, int Score, FindingPriority Priority, int Findings)[] MixedExpected =
    [
        ("pq-key-rsa-signature", QuantumSafety.Vulnerable, false, 80, FindingPriority.Critical, 1),
        ("rsa2048-leaf", QuantumSafety.Vulnerable, false, 50, FindingPriority.Medium, 1),
        ("unknown-key", QuantumSafety.Unknown, false, 45, FindingPriority.Medium, 1),
        ("pq-safe-a", QuantumSafety.Safe, true, 0, FindingPriority.Info, 0),
        ("pq-safe-b", QuantumSafety.Safe, true, 0, FindingPriority.Info, 0),
    ];

    private static (string Name, QuantumSafety Safety, bool IsQuantumSafe, int Score, FindingPriority Priority, int Findings)[] Verdicts(KeyVaultCertificateScan scan) =>
        [.. scan.Certificates.Select(certificate => (certificate.Asset.Name, certificate.Safety, certificate.IsQuantumSafe, certificate.Score, certificate.Priority, certificate.Findings.Count))];

    // Everything a result says about a certificate, as text, so that two results can be compared although their findings are separate objects.
    private static string[] Describe(KeyVaultCertificateScan scan) =>
    [
        .. scan.Certificates.Select(certificate =>
            string.Join(
                "|",
                certificate.Asset.Id,
                certificate.Asset.Name,
                certificate.Asset.Certificate!.Sha256Thumbprint,
                certificate.Safety,
                certificate.IsQuantumSafe,
                certificate.Score,
                certificate.Priority,
                string.Join(";", certificate.Findings.Select(finding => string.Join(",", finding.Id, finding.RuleId, finding.Score, finding.Priority, finding.Safety, finding.Description))))),
    ];

    // The requests that carried a token. The first request to a vault, without one, is seen only by the first test of the process that reads that vault.
    private static string[] Authenticated(AzureTestHarness harness) =>
        [.. harness.Handler.Requests.Where(request => request.Authenticated).Select(request => request.Method + " " + request.Url)];

    private static IReadOnlyList<string> Skipped(KeyVaultCertificateScan scan) =>
        [.. scan.Skipped.Select(skipped => string.Join("|", skipped.ResourceType, skipped.ResourceId, skipped.Reason, skipped.ErrorCode))];

    // 1. The recorded main vault.

    [Fact]
    public async Task The_main_vault_gives_all_twelve_certificates_none_of_them_quantum_safe_and_what_the_shortcut_gives()
    {
        using var all = new AzureTestHarness();
        using var shortcut = new AzureTestHarness();

        var scan = await all.CreateScanner().GetCertificatesAsync(CertificateFixtures.MainVaultUri, Token);
        var vulnerable = await shortcut.CreateScanner().GetVulnerableCertificatesAsync(CertificateFixtures.MainVaultUri, cancellationToken: Token);

        Assert.True(scan.IsComplete);
        Assert.Equal(12, scan.CertificatesExamined);
        Assert.Equal(12, scan.Certificates.Count);
        Assert.All(scan.Certificates, certificate =>
        {
            Assert.False(certificate.IsQuantumSafe);
            Assert.Equal(QuantumSafety.Vulnerable, certificate.Safety);
            Assert.NotEmpty(certificate.Findings);
        });

        // Names, order, findings.
        Assert.Equal(vulnerable.Certificates.Select(certificate => certificate.Asset.Name), scan.Certificates.Select(certificate => certificate.Asset.Name));
        Assert.Equal(Describe(vulnerable), Describe(scan));
        Assert.Equal(vulnerable.CertificatesExamined, scan.CertificatesExamined);

        // The same requests in the same order: the list, then each certificate once.
        var requests = Authenticated(all);
        Assert.Equal(13, requests.Length);
        Assert.Equal(requests, Authenticated(shortcut));
        Assert.All(all.Handler.Requests, request => Assert.Equal("GET", request.Method));
        all.AssertNoUnmatched();
        shortcut.AssertNoUnmatched();
    }

    [Fact]
    public async Task The_vault_overload_and_the_URI_overload_give_the_same_certificates_and_the_URI_overload_does_not_call_resource_manager()
    {
        using var byUriHarness = new AzureTestHarness();
        using var byVaultHarness = new AzureTestHarness();

        var byUri = await byUriHarness.CreateScanner().GetCertificatesAsync(new Uri("https://kv-qday-main.vault.azure.net"), Token);
        var byVault = await byVaultHarness.CreateScanner().GetCertificatesAsync(AzureKeyVault.FromUri(new Uri("https://kv-qday-main.vault.azure.net")), Token);

        Assert.Equal(Describe(byVault), Describe(byUri));
        Assert.Equal(byVault.Vault, byUri.Vault);
        Assert.Equal(12, byUri.Certificates.Count);
        Assert.DoesNotContain(byUriHarness.Handler.Requests, request => request.Url.IdnHost == "management.azure.com");
    }

    // 2. A vault with every kind of verdict.

    [Fact]
    public async Task A_vault_with_every_verdict_gives_all_certificates_each_with_its_exact_verdict_and_the_safe_ones_last()
    {
        using var harness = new AzureTestHarness();
        const string Host = "kv-qday-mixed-all.vault.azure.net";
        Serve(harness, Host, MixedVault(Host));
        var scanner = harness.CreateScanner();

        var scan = await scanner.GetCertificatesAsync(new Uri("https://" + Host), Token);
        var shortcut = await scanner.GetVulnerableCertificatesAsync(new Uri("https://" + Host), cancellationToken: Token);

        Assert.True(scan.IsComplete);
        Assert.Equal(MixedExpected, Verdicts(scan));
        Assert.Equal(5, scan.CertificatesExamined);

        // The safe certificates have no finding, score 0 and priority Info, and sort by name after everything that has a score.
        Assert.All(scan.Certificates.Where(certificate => certificate.IsQuantumSafe), certificate => Assert.Empty(certificate.Findings));

        // The shortcut leaves the safe ones out and counts the same certificates.
        Assert.True(shortcut.IsComplete);
        Assert.Equal(MixedExpected[..3], Verdicts(shortcut));
        Assert.Equal(scan.CertificatesExamined, shortcut.CertificatesExamined);
        Assert.Equal(Describe(shortcut), Describe(scan).Take(3));
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task A_key_that_is_safe_and_a_signature_that_is_not_make_a_certificate_that_is_not_safe()
    {
        using var harness = new AzureTestHarness();
        const string Host = "kv-qday-mixed-key.vault.azure.net";
        Serve(harness, Host, Synthetic(Host, "pq-key-rsa-signature", SyntheticCertificates.MlDsa65, SyntheticCertificates.Sha256WithRsa));

        var scan = await harness.CreateScanner().GetCertificatesAsync(new Uri("https://" + Host), Token);

        var certificate = Assert.Single(scan.Certificates);
        Assert.Equal(["ML-DSA-65", "SHA256withRSA"], certificate.Asset.Algorithms.Select(use => use.Algorithm.Name));
        Assert.Equal([QuantumSafety.Safe, QuantumSafety.Vulnerable], certificate.Asset.Algorithms.Select(use => use.Algorithm.Safety));
        Assert.Equal(QuantumSafety.Vulnerable, certificate.Safety);
        Assert.False(certificate.IsQuantumSafe);
        Assert.Equal("QDAY1002", Assert.Single(certificate.Findings).RuleId);
    }

    // 3. The verdict is not the findings.

    [Fact]
    public async Task A_minimum_priority_of_critical_filters_the_findings_and_leaves_the_verdict_of_what_it_returns_alone()
    {
        using var harness = new AzureTestHarness();
        const string Host = "kv-qday-mixed-crit.vault.azure.net";
        Serve(harness, Host, MixedVault(Host));
        var scanner = harness.CreateScanner();

        var all = await scanner.GetCertificatesAsync(new Uri("https://" + Host), Token);
        var critical = await scanner.GetVulnerableCertificatesAsync(new Uri("https://" + Host), FindingPriority.Critical, Token);

        Assert.Equal(["pq-key-rsa-signature"], critical.Certificates.Select(certificate => certificate.Asset.Name));
        Assert.Equal(5, critical.CertificatesExamined);
        var certificate = Assert.Single(critical.Certificates);
        Assert.Equal(QuantumSafety.Vulnerable, certificate.Safety);
        Assert.False(certificate.IsQuantumSafe);
        Assert.Equal(all.Certificates.Single(other => other.Asset.Name == certificate.Asset.Name).Safety, certificate.Safety);
    }

    [Fact]
    public void The_verdict_of_a_scanned_certificate_comes_from_its_algorithms_and_never_from_its_findings()
    {
        var safe = CryptoAssetOf(QuantumSafety.Safe, QuantumSafety.Safe);
        var vulnerable = CryptoAssetOf(QuantumSafety.Safe, QuantumSafety.Vulnerable);
        var oneFinding = new Finding
        {
            Id = "f-1",
            RuleId = "QDAY1001",
            Title = "title",
            Description = "description",
            AssetId = "asset-1",
            Algorithm = vulnerable.Algorithms[1],
            Safety = QuantumSafety.Vulnerable,
            Exposure = ExposureType.Authentication,
            Remediability = Remediability.CustomerControlled,
            Score = 50,
            Priority = FindingPriority.Medium,
            Factors = [],
        };

        // No finding, but not safe: a priority that filtered every finding away would not make it safe.
        var withoutFindings = new ScannedCertificate { Asset = vulnerable, Findings = [] };
        Assert.Equal(QuantumSafety.Vulnerable, withoutFindings.Safety);
        Assert.False(withoutFindings.IsQuantumSafe);
        Assert.Equal((0, FindingPriority.Info), (withoutFindings.Score, withoutFindings.Priority));

        // A finding, but safe: the finding does not change the verdict.
        var withFinding = new ScannedCertificate { Asset = safe, Findings = [oneFinding] };
        Assert.Equal(QuantumSafety.Safe, withFinding.Safety);
        Assert.True(withFinding.IsQuantumSafe);
        Assert.Equal((50, FindingPriority.Medium), (withFinding.Score, withFinding.Priority));
    }

    private static CryptoAsset CryptoAssetOf(QuantumSafety key, QuantumSafety signature)
    {
        static AlgorithmUse Use(QuantumSafety safety, AlgorithmRole role) => new()
        {
            Algorithm = safety == QuantumSafety.Safe ? AlgorithmCatalog.FromPublicKeyOid(SyntheticCertificates.MlDsa65) : AlgorithmCatalog.Rsa(2048),
            Role = role,
        };

        return new CryptoAsset
        {
            Id = "asset-1",
            Kind = CryptoAssetKind.Certificate,
            Name = "asset-1",
            Location = AssetLocation.Local("asset-1"),
            Algorithms = [Use(key, AlgorithmRole.PublicKey), Use(signature, AlgorithmRole.Signature)],
        };
    }

    // 4. What cannot be read.

    [Fact]
    public async Task A_vault_whose_list_is_refused_is_not_complete_and_has_no_certificates_for_both_methods_alike()
    {
        using var harness = new AzureTestHarness();
        const string Host = "kv-qday-mixed-403.vault.azure.net";

        // The first override that matches answers, so the refusal is registered before the list that Serve registers.
        harness.Handler.Override(request => CertificateFixtures.IsListOf(request, Host), _ => CertificateFixtures.ServiceError(HttpStatusCode.Forbidden, "Forbidden"));
        Serve(harness, Host, MixedVault(Host));
        var scanner = harness.CreateScanner();

        var all = await scanner.GetCertificatesAsync(new Uri("https://" + Host), Token);
        var shortcut = await scanner.GetVulnerableCertificatesAsync(new Uri("https://" + Host), cancellationToken: Token);

        foreach (var scan in new[] { all, shortcut })
        {
            Assert.False(scan.IsComplete);
            Assert.Empty(scan.Certificates);
            Assert.Equal(0, scan.CertificatesExamined);
            var skipped = Assert.Single(scan.Skipped);
            Assert.Equal((SkipReason.Forbidden, "Forbidden", "Microsoft.KeyVault/vaults"), (skipped.Reason, skipped.ErrorCode, skipped.ResourceType));
        }

        Assert.Equal(Skipped(shortcut), Skipped(all));
    }

    [Fact]
    public async Task A_vault_with_one_certificate_that_cannot_be_read_gives_the_others_and_is_not_complete()
    {
        using var harness = new AzureTestHarness();
        const string Host = "kv-qday-mixed-gone.vault.azure.net";
        Entry[] entries =
        [
            Synthetic(Host, "pq-safe", SyntheticCertificates.MlDsa65, SyntheticCertificates.MlDsa65),
            new("gone", () => CertificateFixtures.ServiceError(HttpStatusCode.NotFound, "CertificateNotFound")),
            Synthetic(Host, "pq-key-rsa-signature", SyntheticCertificates.MlDsa65, SyntheticCertificates.Sha256WithRsa),
        ];
        Serve(harness, Host, entries);
        var scanner = harness.CreateScanner();

        var all = await scanner.GetCertificatesAsync(new Uri("https://" + Host), Token);
        var shortcut = await scanner.GetVulnerableCertificatesAsync(new Uri("https://" + Host), cancellationToken: Token);

        Assert.False(all.IsComplete);
        Assert.Equal(["pq-key-rsa-signature", "pq-safe"], all.Certificates.Select(certificate => certificate.Asset.Name));
        Assert.Equal(2, all.CertificatesExamined);
        var skipped = Assert.Single(all.Skipped);
        Assert.Equal(("Microsoft.KeyVault/vaults/certificates", "https://" + Host + "/certificates/gone", SkipReason.NotFound, "CertificateNotFound"), (skipped.ResourceType, skipped.ResourceId, skipped.Reason, skipped.ErrorCode));

        Assert.False(shortcut.IsComplete);
        Assert.Equal(["pq-key-rsa-signature"], shortcut.Certificates.Select(certificate => certificate.Asset.Name));
        Assert.Equal(2, shortcut.CertificatesExamined);
        Assert.Equal(Skipped(all), Skipped(shortcut));
    }

    [Fact]
    public async Task A_vault_that_challenges_for_another_audience_ends_in_a_guard_exception_as_it_does_for_the_shortcut()
    {
        using var harness = new AzureTestHarness();
        const string Host = "kv-qday-mixed-evil.vault.azure.net";
        harness.Handler.Override(
            request => request.Url.IdnHost == Host && !request.Authenticated,
            _ =>
            {
                var response = FixtureReplayHandler.JsonResponse(HttpStatusCode.Unauthorized, "{\"error\":{\"code\":\"Unauthorized\"}}");
                response.Headers.TryAddWithoutValidation("WWW-Authenticate", "Bearer authorization=\"https://login.microsoftonline.com/" + Tenant + "\", resource=\"https://azure.net\"");
                return response;
            });
        var scanner = harness.CreateScanner();

        await Assert.ThrowsAsync<ReadOnlyGuardException>(() => scanner.GetCertificatesAsync(new Uri("https://" + Host), Token));

        Assert.Empty(harness.Credential.Requests);
        Assert.DoesNotContain(harness.Handler.Requests, request => request.Authenticated);
    }

    // 5. Arguments of both overloads.

    [Fact]
    public async Task A_null_vault_or_URI_throws_and_sends_nothing()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();

        var vault = await Assert.ThrowsAsync<ArgumentNullException>(() => scanner.GetCertificatesAsync((AzureKeyVault)null!, Token));
        var uri = await Assert.ThrowsAsync<ArgumentNullException>(() => scanner.GetCertificatesAsync((Uri)null!, Token));

        Assert.Equal("vault", vault.ParamName);
        Assert.Equal("vaultUri", uri.ParamName);
        Assert.Empty(harness.Handler.Requests);
    }

    [Theory]
    [InlineData("https://evil.example/")]
    [InlineData("http://kv-qday-main.vault.azure.net/")]
    [InlineData("https://kv-qday-main.vault.azure.net/certificates")]
    [InlineData("https://kv-qday-main.vault.azure.net/?x=1")]
    [InlineData("https://user@kv-qday-main.vault.azure.net/")]
    [InlineData("https://kv-qday-main.vault.azure.net:8443/")]
    [InlineData("https://kv-qday-main.vault.usgovcloudapi.net/")]
    public async Task A_URI_that_is_not_a_vault_of_the_cloud_throws_and_sends_nothing(string uri)
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();

        await Assert.ThrowsAsync<ArgumentException>(() => scanner.GetCertificatesAsync(new Uri(uri), Token));
        await Assert.ThrowsAsync<ArgumentException>(() => scanner.GetCertificatesAsync(new AzureKeyVault { Name = "kv-qday-main", VaultUri = new Uri(uri) }, Token));

        Assert.Empty(harness.Handler.Requests);
    }

    [Fact]
    public async Task A_vault_without_a_URI_is_one_skipped_entry_and_sends_nothing()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();
        var vault = new AzureKeyVault { Name = "kv-odd", ResourceId = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv-odd" };

        var all = await scanner.GetCertificatesAsync(vault, Token);
        var shortcut = await scanner.GetVulnerableCertificatesAsync(vault, cancellationToken: Token);

        foreach (var scan in new[] { all, shortcut })
        {
            Assert.False(scan.IsComplete);
            Assert.Equal(0, scan.CertificatesExamined);
            Assert.Empty(scan.Certificates);
            var skipped = Assert.Single(scan.Skipped);
            Assert.Equal((vault.ResourceId, SkipReason.Unsupported, "InvalidVaultUri"), (skipped.ResourceId, skipped.Reason, skipped.ErrorCode));
        }

        Assert.Empty(harness.Handler.Requests);
    }

    [Fact]
    public async Task A_token_that_is_already_cancelled_throws_and_sends_nothing()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => scanner.GetCertificatesAsync(AzureKeyVault.FromUri(CertificateFixtures.MainVaultUri), cancelled.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => scanner.GetCertificatesAsync(CertificateFixtures.MainVaultUri, cancelled.Token));

        Assert.Empty(harness.Handler.Requests);
    }
}

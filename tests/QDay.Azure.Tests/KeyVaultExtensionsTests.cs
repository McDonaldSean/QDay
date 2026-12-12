// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Azure.Security.KeyVault.Certificates;
using Azure.Security.KeyVault.Keys;

using Microsoft.Extensions.Logging.Abstractions;

using QDay.Azure.Internal;
using QDay.Core.Algorithms;
using QDay.Core.Scoring;

using static QDay.Azure.Tests.KeyVaultTestData;

namespace QDay.Azure.Tests;

public class KeyVaultExtensionsTests
{
    private static readonly DateTimeOffset NotBefore = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly byte[] RsaCertificate = Make(RSA.Create(2048));
    private static readonly byte[] EcCertificate = Make(ECDsa.Create(ECCurve.NamedCurves.nistP256));

    // The scanner reads a vault that it was given by URI with this scope, and no tenant, location or Resource Manager ID.
    private static readonly VaultToRead UriVault = new() { VaultUri = VaultUri, ScopeId = "https://" + Host };

    [Fact]
    public void An_rsa_certificate_is_not_quantum_safe()
    {
        var certificate = Certificate("rsa-example", RsaCertificate);

        Assert.False(certificate.IsQuantumSafe());
        Assert.Equal(QuantumSafety.Vulnerable, certificate.ToScannedCertificate().Safety);
    }

    [Fact]
    public void An_elliptic_curve_certificate_is_not_quantum_safe_and_has_a_finding()
    {
        var scanned = Certificate("ec-example", EcCertificate).ToScannedCertificate();

        Assert.False(scanned.IsQuantumSafe);
        Assert.NotEmpty(scanned.Findings);
    }

    [Fact]
    public void A_certificate_without_a_policy_is_judged_too()
    {
        var plain = CertificateModelFactory.KeyVaultCertificate(CertificateName("plain"), null, null, RsaCertificate);

        Assert.False(plain.IsQuantumSafe());
    }

    [Fact]
    public async Task A_certificate_gets_the_verdict_the_scanner_path_gives_for_it()
    {
        var certificate = Certificate("same", RsaCertificate);
        var client = new FakeCertificateClient([CertificatePage(null, "same")], new() { ["same"] = certificate });
        var read = await new KeyVaultCertificateReader(_ => client, ProviderName).ReadAsync(UriVault, NullLogger.Instance, TestContext.Current.CancellationToken);
        var evaluator = new FindingEvaluator();
        var expected = KeyVaultVerdicts.Certificate(Assert.Single(read.Assets), evaluator);

        var actual = certificate.ToScannedCertificate(evaluator);

        Assert.Equal(expected.Asset.Id, actual.Asset.Id);
        Assert.Equal("https://" + Host + "/certificates/same", actual.Asset.Id);
        Assert.Equal(expected.Asset.Location, actual.Asset.Location);
        Assert.Equal(expected.Asset.Properties.OrderBy(pair => pair.Key), actual.Asset.Properties.OrderBy(pair => pair.Key));
        Assert.Equal(expected.IsQuantumSafe, actual.IsQuantumSafe);
        Assert.Equal(expected.Safety, actual.Safety);
        Assert.Equal(expected.Findings.Select(finding => (finding.RuleId, finding.Score, finding.AssetId)), actual.Findings.Select(finding => (finding.RuleId, finding.Score, finding.AssetId)));
    }

    [Fact]
    public async Task A_key_gets_the_verdict_the_scanner_path_gives_for_it()
    {
        var key = Key("same", KeyType.Rsa, new byte[256].Select(_ => (byte)0xFF).ToArray(), null, "wrapKey");
        var client = new FakeKeyClient([KeyPage(null, "same")], new() { ["same"] = key });
        var read = await new KeyVaultKeyReader(_ => client, ProviderName).ReadAsync(UriVault, NullLogger.Instance, TestContext.Current.CancellationToken);
        var evaluator = new FindingEvaluator();
        var expected = KeyVaultVerdicts.Key(Assert.Single(read.Assets), evaluator);

        var actual = key.ToScannedKey(evaluator);

        Assert.Equal(expected.Asset.Id, actual.Asset.Id);
        Assert.Equal("https://" + Host + "/keys/same", actual.Asset.Id);
        Assert.Equal(expected.Asset.Location, actual.Asset.Location);
        Assert.Equal(expected.Asset.Properties.OrderBy(pair => pair.Key), actual.Asset.Properties.OrderBy(pair => pair.Key));
        Assert.Equal(expected.Safety, actual.Safety);
        Assert.Equal(expected.Findings.Select(finding => (finding.RuleId, finding.Score, finding.AssetId)), actual.Findings.Select(finding => (finding.RuleId, finding.Score, finding.AssetId)));
    }

    [Fact]
    public void An_rsa_key_is_not_quantum_safe()
    {
        Assert.False(Key("rsa", KeyType.Rsa, new byte[256].Select(_ => (byte)0xFF).ToArray(), null, "sign").IsQuantumSafe());
    }

    [Fact]
    public void An_elliptic_curve_key_is_not_quantum_safe()
    {
        Assert.False(Key("ec", KeyType.Ec, null, KeyCurveName.P256, "sign").IsQuantumSafe());
    }

    [Fact]
    public void A_key_with_no_key_material_is_not_reported_safe()
    {
        var key = KeyModelFactory.KeyVaultKey(KeyName("empty", managed: false), null!);

        var scanned = key.ToScannedKey();

        Assert.False(key.IsQuantumSafe());
        Assert.NotEqual(QuantumSafety.Safe, scanned.Safety);
    }

    [Fact]
    public void The_key_of_a_certificate_still_gets_a_verdict()
    {
        var key = KeyModelFactory.KeyVaultKey(KeyName("backs-certificate", managed: true), Jwk(KeyType.Rsa, new byte[256].Select(_ => (byte)0xFF).ToArray(), null, "sign"));

        Assert.False(key.IsQuantumSafe());
    }

    [Fact]
    public void A_certificate_without_content_is_refused()
    {
        Assert.Throws<ArgumentException>("certificate", () => Certificate("empty", null).IsQuantumSafe());
        Assert.Throws<ArgumentException>("certificate", () => Certificate("empty", []).ToScannedCertificate());
    }

    [Fact]
    public void A_certificate_that_cannot_be_read_throws_the_cryptographic_exception()
    {
        Assert.ThrowsAny<CryptographicException>(() => Certificate("broken", [1, 2, 3]).ToScannedCertificate());
    }

    [Fact]
    public void A_vault_uri_that_is_not_a_vault_is_refused()
    {
        var properties = CertificateModelFactory.CertificateProperties(new Uri("http://example-vault.vault.azure.net/certificates/x"), "x", new Uri("http://example-vault.vault.azure.net/"), VersionId, null, null, null, null, null, null);
        var certificate = CertificateModelFactory.KeyVaultCertificateWithPolicy(properties, null, null, RsaCertificate, null);

        Assert.Throws<ArgumentException>("certificate", () => certificate.IsQuantumSafe());
    }

    [Fact]
    public void Null_is_refused()
    {
        Assert.Throws<ArgumentNullException>("certificate", () => ((KeyVaultCertificate)null!).IsQuantumSafe());
        Assert.Throws<ArgumentNullException>("certificate", () => ((KeyVaultCertificate)null!).ToScannedCertificate());
        Assert.Throws<ArgumentNullException>("key", () => ((KeyVaultKey)null!).IsQuantumSafe());
        Assert.Throws<ArgumentNullException>("key", () => ((KeyVaultKey)null!).ToScannedKey());
    }

    private static byte[] Make(AsymmetricAlgorithm key)
    {
        using (key)
        {
            var subject = new X500DistinguishedName("CN=example-certificate");
            CertificateRequest request = key switch
            {
                RSA rsa => new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
                ECDsa ecdsa => new CertificateRequest(subject, ecdsa, HashAlgorithmName.SHA256),
                _ => throw new InvalidOperationException("Not a key of the tests."),
            };

            using var certificate = request.CreateSelfSigned(NotBefore, NotBefore.AddYears(1));
            return certificate.RawData;
        }
    }
}

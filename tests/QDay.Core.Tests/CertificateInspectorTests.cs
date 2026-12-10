// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using QDay.Core.Algorithms;
using QDay.Core.Certificates;
using QDay.Core.Model;

namespace QDay.Core.Tests;

public class CertificateInspectorTests
{
    private static readonly AssetLocation Location = AssetLocation.Local("test.pem");

    private static AlgorithmUse Use(X509Certificate2 certificate, AlgorithmRole role) =>
        Assert.Single(CertificateInspector.ReadAlgorithms(certificate), u => u.Role == role);

    [Theory]
    [InlineData(2048)]
    [InlineData(3072)]
    [InlineData(4096)]
    public void Rsa_public_key_reports_name_size_family_and_safety(int bits)
    {
        using var test = TestCertificate.Rsa(bits);

        var key = Use(test.Certificate, AlgorithmRole.PublicKey).Algorithm;

        Assert.Equal("RSA-" + bits, key.Name);
        Assert.Equal(bits, key.KeySizeBits);
        Assert.Equal(AlgorithmFamily.Rsa, key.Family);
        Assert.Equal(QuantumSafety.Vulnerable, key.Safety);
        Assert.Equal("1.2.840.113549.1.1.1", key.Oid);

        var signature = Use(test.Certificate, AlgorithmRole.Signature).Algorithm;
        Assert.Equal("SHA256withRSA", signature.Name);
        Assert.Equal("SHA-256", signature.HashAlgorithm);
        Assert.Equal(QuantumSafety.Vulnerable, signature.Safety);
    }

    [Theory]
    [InlineData("nistP256", "EC-P-256", "P-256", 256, "SHA256withECDSA", "SHA-256")]
    [InlineData("nistP384", "EC-P-384", "P-384", 384, "SHA384withECDSA", "SHA-384")]
    [InlineData("nistP521", "EC-P-521", "P-521", 521, "SHA512withECDSA", "SHA-512")]
    public void Ec_public_key_reads_the_curve_and_signature_hash(
        string curveName, string name, string parameterSet, int bits, string signatureName, string hash)
    {
        var hashName = hash switch
        {
            "SHA-384" => HashAlgorithmName.SHA384,
            "SHA-512" => HashAlgorithmName.SHA512,
            _ => HashAlgorithmName.SHA256,
        };
        using var test = TestCertificate.Ec(ECCurve.CreateFromFriendlyName(curveName), new CertificateOptions { Hash = hashName });

        var key = Use(test.Certificate, AlgorithmRole.PublicKey).Algorithm;
        var signature = Use(test.Certificate, AlgorithmRole.Signature).Algorithm;

        Assert.Equal(name, key.Name);
        Assert.Equal(parameterSet, key.ParameterSet);
        Assert.Equal(bits, key.KeySizeBits);
        Assert.Equal(AlgorithmFamily.EllipticCurve, key.Family);
        Assert.Equal(QuantumSafety.Vulnerable, key.Safety);
        Assert.Equal(signatureName, signature.Name);
        Assert.Equal(hash, signature.HashAlgorithm);
    }

    [Fact]
    public void Rsassa_pss_signature_reports_the_hash_from_the_parameters()
    {
        using var test = TestCertificate.Rsa(2048, new CertificateOptions { UsePss = true, Hash = HashAlgorithmName.SHA384 });

        var signature = Use(test.Certificate, AlgorithmRole.Signature).Algorithm;

        Assert.Equal("RSASSA-PSS", signature.Name);
        Assert.Equal("SHA-384", signature.HashAlgorithm);
        Assert.Equal(QuantumSafety.Vulnerable, signature.Safety);
        Assert.Equal("RSA-2048", Use(test.Certificate, AlgorithmRole.PublicKey).Algorithm.Name);
    }

    [Fact]
    public void Ml_dsa_65_public_key_is_described_from_the_oid_alone()
    {
        using var certificate = TestCertificate.WithForeignPublicKey("2.16.840.1.101.3.4.3.18", new byte[1952]);

        var uses = CertificateInspector.ReadAlgorithms(certificate);

        Assert.Equal(2, uses.Count);
        Assert.Equal("ML-DSA-65", uses[0].Algorithm.Name);
        Assert.Equal(AlgorithmFamily.MlDsa, uses[0].Algorithm.Family);
        Assert.Equal(QuantumSafety.Safe, uses[0].Algorithm.Safety);
        Assert.Equal("SHA256withRSA", uses[1].Algorithm.Name);
        Assert.Equal(QuantumSafety.Vulnerable, uses[1].Algorithm.Safety);
    }

    [Fact]
    public void Ed25519_public_key_is_described_from_the_oid_alone()
    {
        using var certificate = TestCertificate.WithForeignPublicKey("1.3.101.112", new byte[32]);

        var key = Use(certificate, AlgorithmRole.PublicKey).Algorithm;

        Assert.Equal("Ed25519", key.Name);
        Assert.Equal(AlgorithmFamily.EdDsa, key.Family);
        Assert.Equal(QuantumSafety.Vulnerable, key.Safety);
    }

    [Fact]
    public void Unrecognised_public_key_oid_is_unknown_and_never_throws()
    {
        using var certificate = TestCertificate.WithForeignPublicKey("1.2.3.4.5", new byte[16]);

        var key = Use(certificate, AlgorithmRole.PublicKey).Algorithm;

        Assert.Equal("1.2.3.4.5", key.Name);
        Assert.Equal(QuantumSafety.Unknown, key.Safety);
    }

    [Fact]
    public void Read_algorithms_returns_public_key_then_signature()
    {
        using var test = TestCertificate.Rsa(2048);

        var uses = CertificateInspector.ReadAlgorithms(test.Certificate);

        Assert.Equal([AlgorithmRole.PublicKey, AlgorithmRole.Signature], uses.Select(u => u.Role));
    }

    [Fact]
    public void Certificate_authority_flag_and_path_length_are_read()
    {
        using var ca = TestCertificate.Rsa(2048, new CertificateOptions
        {
            Subject = "CN=QDay Test CA",
            IsCertificateAuthority = true,
            PathLength = 1,
        });
        using var leaf = TestCertificate.Rsa(2048, new CertificateOptions { Subject = "CN=leaf" }, ca);

        var caDetails = CertificateInspector.ReadDetails(ca.Certificate);
        var leafDetails = CertificateInspector.ReadDetails(leaf.Certificate);

        Assert.True(caDetails.IsCertificateAuthority);
        Assert.Equal(1, caDetails.PathLengthConstraint);
        Assert.True(caDetails.IsSelfIssued);
        Assert.False(leafDetails.IsCertificateAuthority);
        Assert.Null(leafDetails.PathLengthConstraint);
        Assert.False(leafDetails.IsSelfIssued);
        Assert.Equal(caDetails.Subject, leafDetails.Issuer);
    }

    [Fact]
    public void Certificate_authority_without_a_path_length_has_none()
    {
        using var ca = TestCertificate.Rsa(2048, new CertificateOptions { IsCertificateAuthority = true });

        var details = CertificateInspector.ReadDetails(ca.Certificate);

        Assert.True(details.IsCertificateAuthority);
        Assert.Null(details.PathLengthConstraint);
    }

    [Theory]
    [InlineData(2024, 3, 5, 6, 7, 8, 2034, 12, 31, 23, 59, 59)]
    [InlineData(2049, 12, 31, 23, 59, 59, 2050, 1, 1, 0, 0, 0)]
    [InlineData(2000, 1, 1, 0, 0, 0, 2051, 6, 30, 12, 0, 1)]
    public void Validity_dates_are_utc_and_exact(
        int y1, int mo1, int d1, int h1, int mi1, int s1, int y2, int mo2, int d2, int h2, int mi2, int s2)
    {
        var notBefore = new DateTimeOffset(y1, mo1, d1, h1, mi1, s1, TimeSpan.Zero);
        var notAfter = new DateTimeOffset(y2, mo2, d2, h2, mi2, s2, TimeSpan.Zero);
        using var test = TestCertificate.Rsa(2048, new CertificateOptions { NotBefore = notBefore, NotAfter = notAfter });

        var details = CertificateInspector.ReadDetails(test.Certificate);

        Assert.Equal(notBefore, details.NotBefore);
        Assert.Equal(notAfter, details.NotAfter);
        Assert.Equal(TimeSpan.Zero, details.NotBefore.Offset);
        Assert.Equal(TimeSpan.Zero, details.NotAfter.Offset);
    }

    [Fact]
    public void Thumbprints_and_serial_number_are_upper_case_hex()
    {
        using var test = TestCertificate.Rsa(2048, new CertificateOptions { SerialNumber = [0x0A, 0xBC, 0xDE, 0xF0, 0x12] });

        var details = CertificateInspector.ReadDetails(test.Certificate);

        Assert.Equal(Convert.ToHexString(SHA256.HashData(test.Certificate.RawData)), details.Sha256Thumbprint);
        Assert.Equal(test.Certificate.Thumbprint, details.Sha1Thumbprint);
        Assert.Equal(64, details.Sha256Thumbprint.Length);
        Assert.Equal(40, details.Sha1Thumbprint.Length);
        Assert.Equal("0ABCDEF012", details.SerialNumber);
        foreach (var value in new[] { details.Sha256Thumbprint, details.Sha1Thumbprint, details.SerialNumber })
        {
            Assert.Equal(value.ToUpperInvariant(), value);
        }
    }

    [Fact]
    public void Serial_number_with_the_high_bit_set_has_no_padding_byte()
    {
        using var test = TestCertificate.Rsa(2048, new CertificateOptions { SerialNumber = [0xFE, 0xDC, 0xBA] });

        var details = CertificateInspector.ReadDetails(test.Certificate);

        Assert.Equal("FEDCBA", details.SerialNumber);
    }

    [Fact]
    public void Subject_alternative_names_are_prefixed_and_in_ordinal_order()
    {
        using var test = TestCertificate.Rsa(2048, new CertificateOptions
        {
            DnsNames = ["www.example.com", "api.example.com", "Zeta.example.com"],
            IpAddresses = [IPAddress.Parse("10.0.0.5"), IPAddress.Parse("192.168.1.1")],
        });

        var details = CertificateInspector.ReadDetails(test.Certificate);

        Assert.Equal(
            [
                "DNS:Zeta.example.com",
                "DNS:api.example.com",
                "DNS:www.example.com",
                "IP:10.0.0.5",
                "IP:192.168.1.1",
            ],
            details.SubjectAlternativeNames);
    }

    [Fact]
    public void Key_usages_come_in_a_fixed_order()
    {
        using var test = TestCertificate.Rsa(2048, new CertificateOptions
        {
            KeyUsages = X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.CrlSign
                | X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.NonRepudiation,
        });

        var details = CertificateInspector.ReadDetails(test.Certificate);

        Assert.Equal(
            ["digitalSignature", "nonRepudiation", "keyEncipherment", "keyCertSign", "cRLSign"],
            details.KeyUsages);
    }

    [Fact]
    public void Extended_key_usages_use_names_and_fall_back_to_the_oid()
    {
        using var test = TestCertificate.Rsa(2048, new CertificateOptions
        {
            ExtendedKeyUsageOids = ["1.3.6.1.5.5.7.3.2", "1.3.6.1.5.5.7.3.1", "1.2.3.4.5"],
        });

        var details = CertificateInspector.ReadDetails(test.Certificate);

        Assert.Equal(["clientAuth", "serverAuth", "1.2.3.4.5"], details.ExtendedKeyUsages);
    }

    [Fact]
    public void Missing_extensions_give_empty_lists()
    {
        using var test = TestCertificate.Rsa(2048);

        var details = CertificateInspector.ReadDetails(test.Certificate);

        Assert.Empty(details.SubjectAlternativeNames);
        Assert.Empty(details.KeyUsages);
        Assert.Empty(details.ExtendedKeyUsages);
        Assert.False(details.IsCertificateAuthority);
    }

    [Fact]
    public void Byte_overload_accepts_der()
    {
        using var test = TestCertificate.Rsa(2048);

        var asset = CertificateInspector.Inspect(test.Certificate.RawData, Location);

        Assert.Equal(CryptoAssetKind.Certificate, asset.Kind);
        Assert.Equal(CertificateInspector.ReadDetails(test.Certificate), asset.Certificate);
    }

    [Fact]
    public void Byte_overload_accepts_pem()
    {
        using var test = TestCertificate.Rsa(2048);
        var pem = "# a comment before the block\n" + test.Certificate.ExportCertificatePem() + "\n";

        var asset = CertificateInspector.Inspect(Encoding.ASCII.GetBytes(pem), Location);

        Assert.Equal(CertificateInspector.ReadDetails(test.Certificate), asset.Certificate);
        Assert.Equal(CertificateInspector.ReadAlgorithms(test.Certificate), asset.Algorithms);
    }

    [Fact]
    public void Malformed_bytes_throw_cryptographic_exception()
    {
        using var test = TestCertificate.Rsa(2048);
        var truncated = test.Certificate.RawData[..^10];
        var badPem = Encoding.ASCII.GetBytes("-----BEGIN CERTIFICATE-----\n!!!! not base64 !!!!\n-----END CERTIFICATE-----\n");

        Assert.ThrowsAny<CryptographicException>(() => CertificateInspector.Inspect(new byte[] { 1, 2, 3 }, Location));
        Assert.ThrowsAny<CryptographicException>(() => CertificateInspector.Inspect(truncated, Location));
        Assert.ThrowsAny<CryptographicException>(() => CertificateInspector.Inspect(badPem, Location));
        Assert.ThrowsAny<CryptographicException>(() => CertificateInspector.Inspect(ReadOnlySpan<byte>.Empty, Location));
    }

    [Fact]
    public void Name_is_the_explicit_name_first()
    {
        using var test = TestCertificate.Rsa(2048, new CertificateOptions { Subject = "CN=from-subject" });

        var asset = CertificateInspector.Inspect(test.Certificate, Location, "explicit");

        Assert.Equal("explicit", asset.Name);
    }

    [Fact]
    public void Name_falls_back_to_the_common_name()
    {
        using var test = TestCertificate.Rsa(2048, new CertificateOptions { Subject = "O=Example, CN=from-subject" });

        var asset = CertificateInspector.Inspect(test.Certificate, Location);

        Assert.Equal("from-subject", asset.Name);
    }

    [Fact]
    public void Name_falls_back_to_the_sha256_thumbprint()
    {
        using var test = TestCertificate.Rsa(2048, new CertificateOptions { Subject = "O=Example" });

        var asset = CertificateInspector.Inspect(test.Certificate, Location);

        Assert.Equal(Convert.ToHexString(SHA256.HashData(test.Certificate.RawData)), asset.Name);
    }

    [Fact]
    public void Inspect_fills_the_asset_from_the_location()
    {
        using var test = TestCertificate.Ec(ECCurve.NamedCurves.nistP256);
        var location = new AssetLocation
        {
            ProviderId = "azure",
            ResourceId = "https://vault.example/certificates/c1",
            ResourceType = "Microsoft.KeyVault/vaults/certificates",
        };

        var asset = CertificateInspector.Inspect(test.Certificate, location);

        Assert.Equal(location.ResourceId, asset.Id);
        Assert.Equal(location, asset.Location);
        Assert.Equal(CryptoAssetKind.Certificate, asset.Kind);
        Assert.Equal(CertificateInspector.ReadAlgorithms(test.Certificate), asset.Algorithms);
        Assert.NotNull(asset.Certificate);
    }

    [Fact]
    public void Null_arguments_throw()
    {
        using var test = TestCertificate.Rsa(2048);

        Assert.Throws<ArgumentNullException>(() => CertificateInspector.Inspect((X509Certificate2)null!, Location));
        Assert.Throws<ArgumentNullException>(() => CertificateInspector.Inspect(test.Certificate, null!));
        Assert.Throws<ArgumentNullException>(() => CertificateInspector.ReadDetails(null!));
        Assert.Throws<ArgumentNullException>(() => CertificateInspector.ReadAlgorithms(null!));
    }
}

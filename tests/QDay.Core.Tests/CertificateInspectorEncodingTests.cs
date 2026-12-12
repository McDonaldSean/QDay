// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using QDay.Core.Algorithms;
using QDay.Core.Certificates;
using QDay.Core.Model;

namespace QDay.Core.Tests;

/// <summary>Real-world encodings the inspector must read: legacy extensions, other key types, odd signature parameters, PEM variants.</summary>
public class CertificateInspectorEncodingTests
{
    private const string RsaPss = "1.2.840.113549.1.1.10";

    private static AlgorithmUse Use(X509Certificate2 certificate, AlgorithmRole role) =>
        Assert.Single(CertificateInspector.ReadAlgorithms(certificate), u => u.Role == role);

    private static byte[] PssIdentifier(Action<AsnWriter>? writeParameters, string? hashOid = null)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(RsaPss);
            if (writeParameters is not null)
            {
                writeParameters(writer);
            }
            else if (hashOid is not null)
            {
                using (writer.PushSequence())
                using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0)))
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(hashOid);
                    writer.WriteNull();
                }
            }
        }

        return writer.Encode();
    }

    private static byte[] DomainParameters(int primeBits, bool withQ)
    {
        var prime = new byte[primeBits / 8];
        prime[0] = 0x80;
        prime[^1] = 0x01;
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteIntegerUnsigned(prime);
            if (withQ)
            {
                writer.WriteIntegerUnsigned(new byte[] { 0x80, 0x01 });
            }

            writer.WriteIntegerUnsigned(new byte[] { 0x02 });
        }

        return writer.Encode();
    }

    private static byte[] IntegerKey()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteIntegerUnsigned(new byte[] { 0x05, 0x06 });
        return writer.Encode();
    }

    [Fact]
    public void Legacy_basic_constraints_oid_marks_a_certificate_authority()
    {
        // subjectType BIT STRING { cA(0) } with a path length of 3, as in old root certificates.
        var legacy = new X509Extension(new Oid("2.5.29.10"), [0x30, 0x07, 0x03, 0x02, 0x07, 0x80, 0x02, 0x01, 0x03], critical: false);
        using var certificate = TestCertificate.WithForeignPublicKey(
            "1.3.101.112",
            new byte[32],
            options: new CertificateOptions { ExtraExtensions = [legacy] });

        var details = CertificateInspector.ReadDetails(certificate);

        Assert.True(details.IsCertificateAuthority);
        Assert.Equal(3, details.PathLengthConstraint);
    }

    [Fact]
    public void Legacy_basic_constraints_oid_for_an_end_entity_is_not_a_certificate_authority()
    {
        var legacy = new X509Extension(new Oid("2.5.29.10"), [0x30, 0x04, 0x03, 0x02, 0x06, 0x40], critical: false);
        using var certificate = TestCertificate.WithForeignPublicKey(
            "1.3.101.112",
            new byte[32],
            options: new CertificateOptions { ExtraExtensions = [legacy] });

        var details = CertificateInspector.ReadDetails(certificate);

        Assert.False(details.IsCertificateAuthority);
        Assert.Null(details.PathLengthConstraint);
    }

    [Fact]
    public void Dsa_key_size_comes_from_the_prime_in_the_parameters()
    {
        using var certificate = TestCertificate.WithForeignPublicKey("1.2.840.10040.4.1", IntegerKey(), DomainParameters(2048, withQ: true));

        var key = Use(certificate, AlgorithmRole.PublicKey).Algorithm;

        Assert.Equal("DSA-2048", key.Name);
        Assert.Equal(AlgorithmFamily.Dsa, key.Family);
        Assert.Equal(QuantumSafety.Vulnerable, key.Safety);
        Assert.Equal(2048, key.KeySizeBits);
    }

    [Fact]
    public void Diffie_hellman_key_size_comes_from_the_prime_in_the_parameters()
    {
        using var certificate = TestCertificate.WithForeignPublicKey("1.2.840.10046.2.1", IntegerKey(), DomainParameters(1024, withQ: false));

        var key = Use(certificate, AlgorithmRole.PublicKey).Algorithm;

        Assert.Equal("DH-1024", key.Name);
        Assert.Equal(AlgorithmFamily.DiffieHellman, key.Family);
        Assert.Equal(QuantumSafety.Vulnerable, key.Safety);
    }

    [Fact]
    public void Dsa_key_without_parameters_has_no_size_but_is_still_vulnerable()
    {
        using var certificate = TestCertificate.WithForeignPublicKey("1.2.840.10040.4.1", IntegerKey());

        var key = Use(certificate, AlgorithmRole.PublicKey).Algorithm;

        Assert.Equal("DSA", key.Name);
        Assert.Null(key.KeySizeBits);
        Assert.Equal(QuantumSafety.Vulnerable, key.Safety);
    }

    [Fact]
    public void Elliptic_curve_key_with_explicit_parameters_has_no_curve_but_is_still_vulnerable()
    {
        var explicitParameters = new AsnWriter(AsnEncodingRules.DER);
        using (explicitParameters.PushSequence())
        {
            explicitParameters.WriteInteger(1); // specifiedCurve: version ecpVer1
        }

        using var certificate = TestCertificate.WithForeignPublicKey("1.2.840.10045.2.1", new byte[65], explicitParameters.Encode());

        var key = Use(certificate, AlgorithmRole.PublicKey).Algorithm;

        Assert.Equal("EC", key.Name);
        Assert.Equal(AlgorithmFamily.EllipticCurve, key.Family);
        Assert.Equal(QuantumSafety.Vulnerable, key.Safety);
        Assert.Null(key.ParameterSet);
    }

    [Fact]
    public void Pss_parameters_without_a_hash_field_default_to_sha1()
    {
        using var certificate = TestCertificate.WithSignatureAlgorithmIdentifier(PssIdentifier(w =>
        {
            using (w.PushSequence())
            {
            }
        }));

        var signature = Use(certificate, AlgorithmRole.Signature).Algorithm;

        Assert.Equal("RSASSA-PSS", signature.Name);
        Assert.Equal("SHA-1", signature.HashAlgorithm);
    }

    [Fact]
    public void Absent_pss_parameters_leave_the_hash_unknown()
    {
        using var certificate = TestCertificate.WithSignatureAlgorithmIdentifier(PssIdentifier(null));

        var signature = Use(certificate, AlgorithmRole.Signature).Algorithm;

        Assert.Equal("RSASSA-PSS", signature.Name);
        Assert.Null(signature.HashAlgorithm);
        Assert.Equal(QuantumSafety.Vulnerable, signature.Safety);
    }

    [Theory]
    [InlineData("2.16.840.1.101.3.4.2.6", "SHA-512/256")]
    [InlineData("2.16.840.1.101.3.4.2.1", "SHA-256")]
    [InlineData("2.16.840.1.101.3.4.2.9", "SHA3-384")]
    [InlineData("1.2.3.4.5", "1.2.3.4.5")]
    public void Pss_hash_oids_map_to_names_and_unmapped_ones_keep_the_oid(string hashOid, string expected)
    {
        using var certificate = TestCertificate.WithSignatureAlgorithmIdentifier(PssIdentifier(null, hashOid));

        var signature = Use(certificate, AlgorithmRole.Signature).Algorithm;

        Assert.Equal("RSASSA-PSS", signature.Name);
        Assert.Equal(expected, signature.HashAlgorithm);
    }

    [Fact]
    public void Md2_rsa_signature_is_a_vulnerable_rsa_signature_not_unknown()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier("1.2.840.113549.1.1.2");
            writer.WriteNull();
        }

        using var certificate = TestCertificate.WithSignatureAlgorithmIdentifier(writer.Encode());

        var signature = Use(certificate, AlgorithmRole.Signature).Algorithm;

        Assert.Equal("MD2withRSA", signature.Name);
        Assert.Equal("MD2", signature.HashAlgorithm);
        Assert.Equal(AlgorithmFamily.Rsa, signature.Family);
        Assert.Equal(QuantumSafety.Vulnerable, signature.Safety);
    }

    [Fact]
    public void A_multi_valued_common_name_is_not_used_as_the_name()
    {
        // One part of the name holds a common name and an organization: CN=multi+O=org.
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        using (writer.PushSetOf())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier("2.5.4.3");
                writer.WriteCharacterString(UniversalTagNumber.UTF8String, "multi");
            }

            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier("2.5.4.10");
                writer.WriteCharacterString(UniversalTagNumber.UTF8String, "org");
            }
        }

        using var test = TestCertificate.Rsa(2048, new CertificateOptions { SubjectName = new X500DistinguishedName(writer.Encode()) });
        Assert.True(Assert.Single(test.Certificate.SubjectName.EnumerateRelativeDistinguishedNames()).HasMultipleElements);

        var asset = CertificateInspector.Inspect(test.Certificate, AssetLocation.Local("x"));

        Assert.Equal(CertificateInspector.ReadDetails(test.Certificate).Sha256Thumbprint, asset.Name);
    }

    [Fact]
    public void Several_common_names_give_a_deterministic_name()
    {
        using var test = TestCertificate.Rsa(2048, new CertificateOptions { Subject = "CN=first, CN=second" });

        var first = CertificateInspector.Inspect(test.Certificate, AssetLocation.Local("x")).Name;
        var second = CertificateInspector.Inspect(test.Certificate, AssetLocation.Local("x")).Name;

        Assert.Equal(first, second);
        Assert.True(first is "first" or "second", first);
    }

    [Fact]
    public void Pem_with_several_blocks_describes_the_first_certificate()
    {
        using var one = TestCertificate.Rsa(2048, new CertificateOptions { Subject = "CN=one" });
        using var two = TestCertificate.Rsa(3072, new CertificateOptions { Subject = "CN=two" });
        var bundle = one.Certificate.ExportCertificatePem() + "\n" + two.Certificate.ExportCertificatePem() + "\n";

        var asset = CertificateInspector.Inspect(Encoding.ASCII.GetBytes(bundle), AssetLocation.Local("x"));

        Assert.Equal(CertificateInspector.ReadDetails(one.Certificate), asset.Certificate);
    }

    [Fact]
    public void Pem_with_crlf_line_endings_is_read()
    {
        using var test = TestCertificate.Rsa(2048);
        var pem = test.Certificate.ExportCertificatePem().Replace("\n", "\r\n", StringComparison.Ordinal);

        var asset = CertificateInspector.Inspect(Encoding.ASCII.GetBytes(pem), AssetLocation.Local("x"));

        Assert.Equal(CertificateInspector.ReadDetails(test.Certificate), asset.Certificate);
    }
}

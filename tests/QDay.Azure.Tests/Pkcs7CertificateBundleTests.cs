// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Formats.Asn1;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

public class Pkcs7CertificateBundleTests
{
    private static readonly byte[] Rsa = PublicCertBundles.Rsa();

    [Fact]
    public void A_bundle_with_one_certificate_gives_that_certificate()
    {
        Assert.True(Pkcs7CertificateBundle.TryRead(PublicCertBundles.Of(Rsa), out var certificates, out _));

        Assert.Equal(Rsa, Assert.Single(certificates));
    }

    [Fact]
    public void A_bundle_with_a_leaf_and_its_chain_gives_every_certificate()
    {
        var (leaf, intermediate, root) = PublicCertBundles.Chain();

        Assert.True(Pkcs7CertificateBundle.TryRead(PublicCertBundles.Of(leaf, intermediate, root), out var certificates, out _));

        Assert.Equal(3, certificates.Count);
        Assert.Contains(certificates, certificate => certificate.AsSpan().SequenceEqual(leaf));
        Assert.Contains(certificates, certificate => certificate.AsSpan().SequenceEqual(intermediate));
        Assert.Contains(certificates, certificate => certificate.AsSpan().SequenceEqual(root));
    }

    [Fact]
    public void A_set_that_is_not_in_the_order_of_DER_is_still_read()
    {
        var (leaf, intermediate, root) = PublicCertBundles.Chain();
        var text = Convert.ToBase64String(PublicCertBundles.UnsortedBundle(root, leaf, intermediate));

        Assert.True(Pkcs7CertificateBundle.TryRead(text, out var certificates, out _));

        Assert.Equal([root, leaf, intermediate], certificates);
    }

    [Fact]
    public void An_empty_set_of_certificates_is_a_bundle_without_certificate()
    {
        var text = Convert.ToBase64String(PublicCertBundles.Bundle());

        Assert.False(Pkcs7CertificateBundle.TryRead(text, out var certificates, out var code));

        Assert.Null(certificates);
        Assert.Equal(Pkcs7CertificateBundle.NoCertificateCode, code);
    }

    [Fact]
    public void A_signed_data_without_the_field_of_certificates_is_a_bundle_without_certificate()
    {
        var text = Convert.ToBase64String(PublicCertBundles.Write(AsnEncodingRules.DER, PublicCertBundles.SignedDataOid, _ => { }, withCertificates: false));

        Assert.False(Pkcs7CertificateBundle.TryRead(text, out _, out var code));

        Assert.Equal(Pkcs7CertificateBundle.NoCertificateCode, code);
    }

    [Fact]
    public void An_entry_of_the_set_that_is_not_a_certificate_is_left_out_and_the_certificate_is_kept()
    {
        var text = Convert.ToBase64String(PublicCertBundles.Write(AsnEncodingRules.DER, PublicCertBundles.SignedDataOid, writer =>
        {
            writer.WriteEncodedValue(Rsa);
            writer.WriteOctetString([1, 2, 3], new Asn1Tag(TagClass.ContextSpecific, 2));
        }));

        Assert.True(Pkcs7CertificateBundle.TryRead(text, out var certificates, out _));

        Assert.Equal(Rsa, Assert.Single(certificates));
    }

    [Fact]
    public void A_content_type_that_is_not_signed_data_is_not_read()
    {
        var text = Convert.ToBase64String(PublicCertBundles.Write(AsnEncodingRules.DER, PublicCertBundles.DataOid, writer => writer.WriteEncodedValue(Rsa)));

        Assert.False(Pkcs7CertificateBundle.TryRead(text, out _, out var code));

        Assert.Equal(Pkcs7CertificateBundle.UnreadableCode, code);
    }

    [Fact]
    public void Data_after_the_content_info_is_not_read()
    {
        var text = Convert.ToBase64String([.. PublicCertBundles.Bundle(Rsa), 0]);

        Assert.False(Pkcs7CertificateBundle.TryRead(text, out _, out var code));

        Assert.Equal(Pkcs7CertificateBundle.UnreadableCode, code);
    }

    [Fact]
    public void A_truncated_bundle_is_not_read()
    {
        var bundle = PublicCertBundles.Bundle(Rsa);
        var text = Convert.ToBase64String(bundle.AsSpan(0, bundle.Length / 2));

        Assert.False(Pkcs7CertificateBundle.TryRead(text, out _, out var code));

        Assert.Equal(Pkcs7CertificateBundle.UnreadableCode, code);
    }

    [Theory]
    [InlineData("")]
    [InlineData("this is not base64!")]
    [InlineData("AAAA")]
    [InlineData("MIIB")]
    public void Text_that_is_not_a_bundle_is_not_read(string text)
    {
        Assert.False(Pkcs7CertificateBundle.TryRead(text, out _, out var code));

        Assert.Equal(Pkcs7CertificateBundle.UnreadableCode, code);
    }

    [Fact]
    public void No_text_is_not_read()
    {
        Assert.False(Pkcs7CertificateBundle.TryRead(null, out _, out var code));

        Assert.Equal(Pkcs7CertificateBundle.UnreadableCode, code);
    }

    [Fact]
    public void A_bundle_that_is_BER_with_an_indefinite_length_and_not_DER_is_not_read()
    {
        // SEQUENCE (indefinite length) { OID signedData, [0] (indefinite) { ... } }: valid BER, refused by the strict reader before anything inside is looked at.
        byte[] ber = [0x30, 0x80, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02, 0xA0, 0x80, 0x00, 0x00, 0x00, 0x00];

        Assert.False(Pkcs7CertificateBundle.TryRead(Convert.ToBase64String(ber), out _, out var code));

        Assert.Equal(Pkcs7CertificateBundle.UnreadableCode, code);
    }

    [Fact]
    public void A_text_longer_than_the_limit_is_refused_before_it_is_decoded()
    {
        var text = new string('A', Pkcs7CertificateBundle.MaxEncodedLength + 1);

        Assert.False(Pkcs7CertificateBundle.TryRead(text, out _, out var code));

        Assert.Equal(Pkcs7CertificateBundle.TooLargeCode, code);
    }

    [Fact]
    public void A_bundle_with_more_certificates_than_the_limit_is_refused()
    {
        var text = Convert.ToBase64String(PublicCertBundles.Bundle(Enumerable.Repeat(Rsa, Pkcs7CertificateBundle.MaxCertificates + 1).ToArray()));

        Assert.False(Pkcs7CertificateBundle.TryRead(text, out _, out var code));

        Assert.Equal(Pkcs7CertificateBundle.TooManyCode, code);
    }

    [Fact]
    public void A_bundle_with_exactly_the_most_certificates_is_read()
    {
        var text = Convert.ToBase64String(PublicCertBundles.Bundle(Enumerable.Repeat(Rsa, Pkcs7CertificateBundle.MaxCertificates).ToArray()));

        Assert.True(Pkcs7CertificateBundle.TryRead(text, out var certificates, out _));

        Assert.Equal(Pkcs7CertificateBundle.MaxCertificates, certificates.Count);
    }
}

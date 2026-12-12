// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace QDay.Azure.Tests;

/// <summary>
/// Certificates made in the test, and the PKCS#7 bundles that Azure gives as <c>publicCertData</c> (a DER <c>ContentInfo</c> of signed data that holds only certificates), written with
/// <see cref="AsnWriter"/>. Every name is made up. Nothing here is taken from a service.
/// </summary>
internal static class PublicCertBundles
{
    public const string SignedDataOid = "1.2.840.113549.1.7.2";
    public const string DataOid = "1.2.840.113549.1.7.1";

    private static readonly DateTimeOffset NotBefore = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    /// <summary>A self-signed certificate with a new RSA key of 2048 bits, as DER.</summary>
    public static byte[] Rsa(string commonName = "listener-rsa.example.test") => SelfSigned(RSA.Create(2048), commonName);

    /// <summary>A self-signed certificate with a new P-256 key, as DER.</summary>
    public static byte[] Ec(string commonName = "listener-ec.example.test") => SelfSigned(ECDsa.Create(ECCurve.NamedCurves.nistP256), commonName);

    /// <summary>A chain of a self-signed root, an intermediate that the root signed and a leaf that the intermediate signed, each as DER.</summary>
    public static (byte[] Leaf, byte[] Intermediate, byte[] Root) Chain()
    {
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        var rootRequest = new CertificateRequest("CN=example-root", rootKey, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var root = rootRequest.CreateSelfSigned(NotBefore, NotBefore.AddYears(5));

        var intermediateRequest = new CertificateRequest("CN=example-intermediate", intermediateKey, HashAlgorithmName.SHA256);
        intermediateRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var intermediatePublic = intermediateRequest.Create(root, NotBefore, NotBefore.AddYears(3), [1]);
        using var intermediate = intermediatePublic.CopyWithPrivateKey(intermediateKey);

        var leafRequest = new CertificateRequest("CN=listener.example.test", leafKey, HashAlgorithmName.SHA256);
        using var leaf = leafRequest.Create(intermediate, NotBefore, NotBefore.AddYears(1), [2]);

        return (leaf.RawData, intermediatePublic.RawData, root.RawData);
    }

    /// <summary>Two leaves that the same intermediate signed, and that intermediate, as DER.</summary>
    public static (byte[] FirstLeaf, byte[] SecondLeaf, byte[] Intermediate) TwoLeaves()
    {
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        var rootRequest = new CertificateRequest("CN=example-root", rootKey, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var root = rootRequest.CreateSelfSigned(NotBefore, NotBefore.AddYears(5));

        var intermediateRequest = new CertificateRequest("CN=example-intermediate", intermediateKey, HashAlgorithmName.SHA256);
        intermediateRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var intermediatePublic = intermediateRequest.Create(root, NotBefore, NotBefore.AddYears(3), [1]);
        using var intermediate = intermediatePublic.CopyWithPrivateKey(intermediateKey);

        byte[] Leaf(string name, byte serial)
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var leaf = new CertificateRequest("CN=" + name, key, HashAlgorithmName.SHA256).Create(intermediate, NotBefore, NotBefore.AddYears(1), [serial]);
            return leaf.RawData;
        }

        return (Leaf("first.example.test", 2), Leaf("second.example.test", 3), intermediatePublic.RawData);
    }

    /// <summary>Makes the text of <c>publicCertData</c> for these certificates.</summary>
    public static string Of(params byte[][] certificates) => Convert.ToBase64String(Bundle(certificates));

    /// <summary>Makes the DER bytes of a certs-only bundle. The set is sorted, as DER says.</summary>
    public static byte[] Bundle(params byte[][] certificates) => Write(AsnEncodingRules.DER, SignedDataOid, writer =>
    {
        foreach (var certificate in certificates)
        {
            writer.WriteEncodedValue(certificate);
        }
    });

    /// <summary>Makes the DER bytes of a bundle whose set of certificates is in the order given (the one thing that is not DER about it).</summary>
    public static byte[] UnsortedBundle(params byte[][] certificates) => Write(AsnEncodingRules.BER, SignedDataOid, writer =>
    {
        foreach (var certificate in certificates)
        {
            writer.WriteEncodedValue(certificate);
        }
    });

    /// <summary>Makes the DER bytes of a bundle with this content type and this body of the set of certificates.</summary>
    public static byte[] Write(AsnEncodingRules rules, string contentType, Action<AsnWriter> writeCertificates, bool withCertificates = true)
    {
        var writer = new AsnWriter(rules);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(contentType);
            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0)))
            using (writer.PushSequence())
            {
                writer.WriteInteger(1);
                using (writer.PushSetOf())
                {
                }

                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(DataOid);
                }

                if (withCertificates)
                {
                    using (writer.PushSetOf(new Asn1Tag(TagClass.ContextSpecific, 0)))
                    {
                        writeCertificates(writer);
                    }
                }

                using (writer.PushSetOf())
                {
                }
            }
        }

        return writer.Encode();
    }

    private static byte[] SelfSigned(AsymmetricAlgorithm key, string commonName)
    {
        using (key)
        {
            var subject = new X500DistinguishedName("CN=" + commonName);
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

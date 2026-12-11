// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace QDay.Azure.Tests;

/// <summary>
/// Builds certificates that the operating system cannot create, for example one with an ML-DSA key: the public key and the signature are arbitrary bytes under a chosen
/// algorithm identifier. No private key exists. QDay reads the structure of a certificate and never verifies it, so these are enough.
/// The OIDs are the ones of the algorithm tables of QDay.Core.
/// </summary>
internal static class SyntheticCertificates
{
    /// <summary>ML-DSA-65, which the tables classify as safe, as a public key and as a signature algorithm.</summary>
    public const string MlDsa65 = "2.16.840.1.101.3.4.3.18";

    /// <summary>sha256WithRSAEncryption, which the tables classify as vulnerable.</summary>
    public const string Sha256WithRsa = "1.2.840.113549.1.1.11";

    /// <summary>An OID that the tables do not know, so that they classify it as unknown.</summary>
    public const string NotInTheTables = "1.2.3.4.5";

    private const int MlDsa65PublicKeyLength = 1952;

    // Every key carries an ASN.1 NULL as its parameters, as in the certificate helper of QDay.Core.Tests, because the platform's PublicKey cannot
    // leave them out. For ML-DSA that is not what RFC 9881 writes (it has no parameters); the classification does not look at them.
    private static readonly byte[] NullParameters = [0x05, 0x00];

    /// <summary>Creates the DER bytes of a certificate with the given public key algorithm and signature algorithm.</summary>
    /// <param name="name">The common name of the subject; the certificate is self-issued.</param>
    /// <param name="publicKeyOid">The public key algorithm OID, for example <see cref="MlDsa65"/>.</param>
    /// <param name="signatureOid">The signature algorithm OID, for example <see cref="MlDsa65"/> or <see cref="Sha256WithRsa"/>.</param>
    /// <param name="isCertificateAuthority">Whether to add a basic constraints extension that marks the certificate as a certificate authority.</param>
    /// <param name="notAfter">The end of the validity period; it starts on 2024-01-01.</param>
    /// <returns>The DER encoding.</returns>
    public static byte[] Create(string name, string publicKeyOid, string signatureOid, bool isCertificateAuthority = false, int notAfter = 2040)
    {
        var publicKey = new PublicKey(
            new Oid(publicKeyOid),
            new AsnEncodedData(NullParameters),
            new AsnEncodedData(new byte[publicKeyOid == MlDsa65 ? MlDsa65PublicKeyLength : 16]));
        var subject = new X500DistinguishedName("CN=" + name);
        var request = new CertificateRequest(subject, publicKey, HashAlgorithmName.SHA256);
        if (isCertificateAuthority)
        {
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, critical: true));
        }

        // The classical identifier carries the NULL parameters that RFC 8017 asks for; ML-DSA (RFC 9881) has none.
        var identifier = new AsnWriter(AsnEncodingRules.DER);
        using (identifier.PushSequence())
        {
            identifier.WriteObjectIdentifier(signatureOid);
            if (signatureOid == Sha256WithRsa)
            {
                identifier.WriteNull();
            }
        }

        var generator = new FixedSignatureGenerator(publicKey, identifier.Encode(), new byte[64]);
        using var certificate = request.Create(
            subject,
            generator,
            new DateTimeOffset(2024, 1, 1, 0, 0, 0, TimeSpan.Zero),
            new DateTimeOffset(notAfter, 1, 1, 0, 0, 0, TimeSpan.Zero),
            [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF]);
        return certificate.RawData;
    }

    /// <summary>Signs with nothing: it reports a chosen signature algorithm identifier and returns arbitrary signature bytes.</summary>
    private sealed class FixedSignatureGenerator(PublicKey publicKey, byte[] algorithmIdentifier, byte[] signature) : X509SignatureGenerator
    {
        public override byte[] GetSignatureAlgorithmIdentifier(HashAlgorithmName hashAlgorithm) => algorithmIdentifier;

        public override byte[] SignData(byte[] data, HashAlgorithmName hashAlgorithm) => signature;

        protected override PublicKey BuildPublicKey() => publicKey;
    }
}

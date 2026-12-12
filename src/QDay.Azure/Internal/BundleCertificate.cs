// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;

namespace QDay.Azure.Internal;

/// <summary>
/// What is needed of one certificate of a bundle to decide which one is the end entity, read straight from its DER bytes so that no certificate has to load: the encoded subject and issuer
/// names, and whether the basic constraints say it is a certificate authority. The names are compared as the bytes they are encoded with, which is how a chain is usually linked; a name that
/// two certificates encode differently is not seen as the same, and the selection does not rely on the link alone (see <see cref="ApplicationGatewayCertificateReader"/>).
/// </summary>
internal sealed class BundleCertificate
{
    private const string BasicConstraintsOid = "2.5.29.19";

    private static readonly Asn1Tag Version = new(TagClass.ContextSpecific, 0, isConstructed: true);
    private static readonly Asn1Tag Extensions = new(TagClass.ContextSpecific, 3, isConstructed: true);

    private BundleCertificate(byte[] der, byte[] subject, byte[] issuer, bool isCertificateAuthority)
    {
        Der = der;
        Subject = subject;
        Issuer = issuer;
        IsCertificateAuthority = isCertificateAuthority;
    }

    /// <summary>Gets the DER bytes of the certificate.</summary>
    public byte[] Der { get; }

    /// <summary>Gets the encoded subject name.</summary>
    public byte[] Subject { get; }

    /// <summary>Gets the encoded issuer name.</summary>
    public byte[] Issuer { get; }

    /// <summary>Gets a value indicating whether the basic constraints extension says <c>cA</c> is true.</summary>
    public bool IsCertificateAuthority { get; }

    /// <summary>Gets a value indicating whether the subject and the issuer are the same encoded name.</summary>
    public bool IsSelfIssued => Subject.AsSpan().SequenceEqual(Issuer);

    /// <summary>Reads what the selection needs. The rules are those of BER, because only names and one flag are read and the certificate that is chosen is loaded by the platform anyway.</summary>
    /// <param name="der">The encoded certificate.</param>
    /// <param name="certificate">The result, when the method returns <see langword="true"/>.</param>
    /// <returns><see langword="true"/> when the structure down to the extensions could be read.</returns>
    public static bool TryRead(byte[] der, [NotNullWhen(true)] out BundleCertificate? certificate)
    {
        certificate = null;
        try
        {
            var tbs = new AsnReader(der, AsnEncodingRules.BER).ReadSequence().ReadSequence();
            if (tbs.PeekTag().HasSameClassAndValue(Version))
            {
                tbs.ReadEncodedValue();
            }

            tbs.ReadEncodedValue(); // serial number
            tbs.ReadEncodedValue(); // signature algorithm
            var issuer = tbs.ReadEncodedValue().ToArray();
            tbs.ReadEncodedValue(); // validity
            var subject = tbs.ReadEncodedValue().ToArray();
            tbs.ReadEncodedValue(); // subject public key info

            var isCertificateAuthority = false;
            while (tbs.HasData)
            {
                if (!tbs.PeekTag().HasSameClassAndValue(Extensions))
                {
                    tbs.ReadEncodedValue(); // the optional unique identifiers
                    continue;
                }

                var list = tbs.ReadSequence(Extensions).ReadSequence();
                while (list.HasData)
                {
                    var extension = list.ReadSequence();
                    var oid = extension.ReadObjectIdentifier();
                    if (extension.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean))
                    {
                        extension.ReadBoolean();
                    }

                    var value = extension.ReadOctetString();
                    if (oid == BasicConstraintsOid)
                    {
                        var constraints = new AsnReader(value, AsnEncodingRules.BER).ReadSequence();
                        isCertificateAuthority = constraints.HasData && constraints.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean) && constraints.ReadBoolean();
                    }
                }
            }

            certificate = new BundleCertificate(der, subject, issuer, isCertificateAuthority);
            return true;
        }
        catch (AsnContentException)
        {
            return false;
        }
    }
}

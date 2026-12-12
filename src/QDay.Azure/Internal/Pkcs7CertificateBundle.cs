// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;

namespace QDay.Azure.Internal;

/// <summary>
/// Reads the certificates out of the base64 text that Azure gives as <c>publicCertData</c>: a DER PKCS#7 <c>ContentInfo</c> (OID 1.2.840.113549.1.7.2, signed data) that holds only
/// certificates. The structure is <c>ContentInfo ::= SEQUENCE { contentType, [0] EXPLICIT SignedData }</c> and <c>SignedData ::= SEQUENCE { version, digestAlgorithms, encapContentInfo,
/// certificates [0] IMPLICIT SET OF CertificateChoices OPTIONAL, ... }</c>; only the certificates are read, and what follows them in the signed data is left alone.
/// <para>
/// The text is untrusted. It is at most <see cref="MaxEncodedLength"/> characters long, the bytes are read with the strict DER rules of <see cref="AsnReader"/>, nothing may follow the
/// <c>ContentInfo</c>, and at most <see cref="MaxCertificates"/> certificates are taken. Any malformed input is a failure with a short error code and never an exception. The one
/// leniency is the order of the elements of the set of certificates, which is not checked: it changes nothing about what the certificates say, and a bundle that an issuer wrote in another
/// order would otherwise be lost. This class does not look inside a certificate: it hands out each one's encoded bytes, which the caller loads.
/// </para>
/// </summary>
internal static class Pkcs7CertificateBundle
{
    /// <summary>The most characters of base64 that are read. A bundle of a certificate with its chain is a few kilobytes.</summary>
    public const int MaxEncodedLength = 262_144;

    /// <summary>The most certificates that are taken from one bundle.</summary>
    public const int MaxCertificates = 32;

    /// <summary>The error code of a text that is not base64, or whose bytes are not a PKCS#7 bundle that is strict DER.</summary>
    public const string UnreadableCode = "UnreadableCertificateData";

    /// <summary>The error code of a text that is longer than <see cref="MaxEncodedLength"/>.</summary>
    public const string TooLargeCode = "CertificateDataTooLarge";

    /// <summary>The error code of a bundle that holds no certificate.</summary>
    public const string NoCertificateCode = "NoCertificateInBundle";

    /// <summary>The error code of a bundle that holds more than <see cref="MaxCertificates"/> certificates.</summary>
    public const string TooManyCode = "TooManyCertificatesInBundle";

    private const string SignedDataOid = "1.2.840.113549.1.7.2";

    // Both the explicit content of the ContentInfo and the certificates of the SignedData are [0].
    private static readonly Asn1Tag ContextZero = new(TagClass.ContextSpecific, 0, isConstructed: true);

    /// <summary>Reads the certificates of a bundle.</summary>
    /// <param name="base64">The text of <c>publicCertData</c>.</param>
    /// <param name="certificates">The encoded certificates (each one DER bytes of a <c>Certificate</c> sequence), in the order of the bundle, when the method returns <see langword="true"/>. At least one.</param>
    /// <param name="errorCode">The error code when the method returns <see langword="false"/>: <see cref="UnreadableCode"/>, <see cref="TooLargeCode"/>, <see cref="NoCertificateCode"/> or <see cref="TooManyCode"/>.</param>
    /// <returns><see langword="true"/> when at least one certificate was read.</returns>
    public static bool TryRead(string? base64, [NotNullWhen(true)] out IReadOnlyList<byte[]>? certificates, out string errorCode)
    {
        certificates = null;
        errorCode = UnreadableCode;

        if (string.IsNullOrEmpty(base64))
        {
            return false;
        }

        if (base64.Length > MaxEncodedLength)
        {
            errorCode = TooLargeCode;
            return false;
        }

        var buffer = new byte[(base64.Length / 4 * 3) + 3];
        if (!Convert.TryFromBase64String(base64, buffer, out var written))
        {
            return false;
        }

        var found = new List<byte[]>();
        try
        {
            var reader = new AsnReader(buffer.AsMemory(0, written), AsnEncodingRules.DER);
            var contentInfo = reader.ReadSequence();
            reader.ThrowIfNotEmpty();

            if (contentInfo.ReadObjectIdentifier() != SignedDataOid)
            {
                return false;
            }

            var content = contentInfo.ReadSequence(ContextZero);
            contentInfo.ThrowIfNotEmpty();

            var signedData = content.ReadSequence();
            content.ThrowIfNotEmpty();

            // version INTEGER, digestAlgorithms SET OF, encapContentInfo SEQUENCE: read for their shape and not used.
            signedData.ReadIntegerBytes();
            signedData.ReadSetOf(skipSortOrderValidation: true);
            signedData.ReadSequence();

            if (signedData.HasData && signedData.PeekTag().HasSameClassAndValue(ContextZero))
            {
                var set = signedData.ReadSetOf(skipSortOrderValidation: true, expectedTag: ContextZero);
                while (set.HasData)
                {
                    // CertificateChoices has other alternatives than a plain certificate (they have other tags); only a certificate is taken.
                    var isCertificate = set.PeekTag() == Asn1Tag.Sequence;
                    var encoded = set.ReadEncodedValue();
                    if (!isCertificate)
                    {
                        continue;
                    }

                    if (found.Count >= MaxCertificates)
                    {
                        errorCode = TooManyCode;
                        return false;
                    }

                    found.Add(encoded.ToArray());
                }
            }
        }
        catch (AsnContentException)
        {
            return false;
        }

        if (found.Count == 0)
        {
            errorCode = NoCertificateCode;
            return false;
        }

        certificates = found;
        return true;
    }
}

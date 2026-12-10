// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Asn1;
using System.Numerics;

using QDay.Core.Algorithms;
using QDay.Core.Model;

namespace QDay.Core.Certificates;

/// <summary>Reads the algorithm identifiers of a certificate straight from its DER encoding, without creating key objects.</summary>
internal static class CertificateAsn
{
    private const string RsaPss = "1.2.840.113549.1.1.10";
    private const string EcPublicKey = "1.2.840.10045.2.1";
    private const string Dsa = "1.2.840.10040.4.1";
    private const string DhPublicNumber = "1.2.840.10046.2.1";
    private const string DhKeyAgreement = "1.2.840.113549.1.3.1";
    private const string RsaEncryption = "1.2.840.113549.1.1.1";
    private const string RsaesOaep = "1.2.840.113549.1.1.7";

    private static readonly Dictionary<string, string> HashOids = new(StringComparer.Ordinal)
    {
        ["1.3.14.3.2.26"] = "SHA-1",
        ["2.16.840.1.101.3.4.2.4"] = "SHA-224",
        ["2.16.840.1.101.3.4.2.1"] = "SHA-256",
        ["2.16.840.1.101.3.4.2.2"] = "SHA-384",
        ["2.16.840.1.101.3.4.2.3"] = "SHA-512",
        ["2.16.840.1.101.3.4.2.5"] = "SHA-512/224",
        ["2.16.840.1.101.3.4.2.6"] = "SHA-512/256",
        ["2.16.840.1.101.3.4.2.7"] = "SHA3-224",
        ["2.16.840.1.101.3.4.2.8"] = "SHA3-256",
        ["2.16.840.1.101.3.4.2.9"] = "SHA3-384",
        ["2.16.840.1.101.3.4.2.10"] = "SHA3-512",
    };

    /// <summary>Reads the public-key algorithm and the signature algorithm from a DER certificate.</summary>
    /// <param name="der">The DER encoding of the certificate.</param>
    /// <returns>The public key use followed by the signature use.</returns>
    /// <exception cref="AsnContentException">The structure is not a certificate.</exception>
    internal static IReadOnlyList<AlgorithmUse> ReadAlgorithms(ReadOnlyMemory<byte> der)
    {
        var tbs = OpenTbs(der, out var signatureAlgorithm);
        tbs.ReadEncodedValue(); // validity
        tbs.ReadEncodedValue(); // subject
        var spki = tbs.ReadSequence();

        return
        [
            new AlgorithmUse { Algorithm = ReadPublicKey(spki), Role = AlgorithmRole.PublicKey },
            new AlgorithmUse { Algorithm = ReadSignature(signatureAlgorithm), Role = AlgorithmRole.Signature },
        ];
    }

    /// <summary>Reads the validity period from a DER certificate, exactly as encoded and in UTC.</summary>
    /// <param name="der">The DER encoding of the certificate.</param>
    /// <returns>The start and end of the validity period.</returns>
    /// <exception cref="AsnContentException">The structure is not a certificate.</exception>
    internal static (DateTimeOffset NotBefore, DateTimeOffset NotAfter) ReadValidity(ReadOnlyMemory<byte> der)
    {
        var tbs = OpenTbs(der, out _);
        var validity = tbs.ReadSequence();
        return (ReadTime(validity), ReadTime(validity));
    }

    private static DateTimeOffset ReadTime(AsnReader reader) =>
        reader.PeekTag().HasSameClassAndValue(Asn1Tag.UtcTime)
            ? reader.ReadUtcTime().ToUniversalTime()
            : reader.ReadGeneralizedTime().ToUniversalTime();

    // Leaves the reader at the validity: version, serial number, signature algorithm and issuer are skipped.
    private static AsnReader OpenTbs(ReadOnlyMemory<byte> der, out AsnReader signatureAlgorithm)
    {
        var certificate = new AsnReader(der, AsnEncodingRules.DER).ReadSequence();
        var tbs = certificate.ReadSequence();
        signatureAlgorithm = certificate.ReadSequence();

        if (tbs.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
        {
            tbs.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0)); // version
        }

        tbs.ReadEncodedValue(); // serial number
        tbs.ReadEncodedValue(); // signature algorithm inside the TBS part
        tbs.ReadEncodedValue(); // issuer
        return tbs;
    }

    private static CryptoAlgorithm ReadPublicKey(AsnReader spki)
    {
        var algorithm = spki.ReadSequence();
        var oid = algorithm.ReadObjectIdentifier();
        var hasParameters = algorithm.HasData;
        var keyBits = spki.ReadBitString(out _);

        switch (oid)
        {
            case RsaEncryption or RsaPss or RsaesOaep:
                return AlgorithmCatalog.FromPublicKeyOid(oid, RsaModulusBits(keyBits));

            case EcPublicKey:
                // Parameters are a named curve OID; implicit or explicit curve parameters leave the curve unknown.
                string? curve = null;
                if (hasParameters && algorithm.PeekTag().HasSameClassAndValue(Asn1Tag.ObjectIdentifier))
                {
                    curve = algorithm.ReadObjectIdentifier();
                }

                return AlgorithmCatalog.FromPublicKeyOid(oid, curveOid: curve);

            case Dsa or DhPublicNumber or DhKeyAgreement:
                int? size = null;
                if (hasParameters && algorithm.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence))
                {
                    var parameters = algorithm.ReadSequence();
                    var prime = parameters.ReadIntegerBytes().Span;
                    size = BitLength(prime);
                }

                return AlgorithmCatalog.FromPublicKeyOid(oid, size > 0 ? size : null);

            default:
                return AlgorithmCatalog.FromPublicKeyOid(oid);
        }
    }

    private static CryptoAlgorithm ReadSignature(AsnReader algorithm)
    {
        var oid = algorithm.ReadObjectIdentifier();
        string? hash = null;

        if (oid == RsaPss && algorithm.HasData && algorithm.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence))
        {
            // RSASSA-PSS-params: the hash is [0] and defaults to SHA-1 when the field is left out.
            var parameters = algorithm.ReadSequence();
            hash = "SHA-1";
            var hashTag = new Asn1Tag(TagClass.ContextSpecific, 0);
            if (parameters.HasData && parameters.PeekTag().HasSameClassAndValue(hashTag))
            {
                var hashIdentifier = parameters.ReadSequence(hashTag).ReadSequence();
                var hashOid = hashIdentifier.ReadObjectIdentifier();
                hash = HashOids.TryGetValue(hashOid, out var name) ? name : hashOid;
            }
        }

        return AlgorithmCatalog.FromSignatureOid(oid, hash);
    }

    private static int RsaModulusBits(ReadOnlyMemory<byte> rsaPublicKey)
    {
        var sequence = new AsnReader(rsaPublicKey, AsnEncodingRules.DER).ReadSequence();
        return BitLength(sequence.ReadIntegerBytes().Span);
    }

    private static int BitLength(ReadOnlySpan<byte> unsignedBigEndian)
    {
        var value = new BigInteger(unsignedBigEndian, isUnsigned: true, isBigEndian: true);
        return checked((int)value.GetBitLength());
    }
}

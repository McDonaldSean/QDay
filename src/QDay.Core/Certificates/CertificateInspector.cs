// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using QDay.Core.Model;

namespace QDay.Core.Certificates;

/// <summary>
/// Describes an X.509 certificate for a readiness scan without any cloud call. Algorithms are read from the
/// encoded structures, so a certificate that uses an algorithm the operating system does not support is still
/// described correctly. It never reads or needs a private key, and it never keeps the certificate object.
/// </summary>
public static class CertificateInspector
{
    private const string CommonNameOid = "2.5.4.3";
    private const string BasicConstraintsOid = "2.5.29.19";
    private const string LegacyBasicConstraintsOid = "2.5.29.10";
    private const string KeyUsageOid = "2.5.29.15";
    private const string ExtendedKeyUsageOid = "2.5.29.37";
    private const string SubjectAlternativeNameOid = "2.5.29.17";

    private static readonly (X509KeyUsageFlags Flag, string Name)[] KeyUsageNames =
    [
        (X509KeyUsageFlags.DigitalSignature, "digitalSignature"),
        (X509KeyUsageFlags.NonRepudiation, "nonRepudiation"),
        (X509KeyUsageFlags.KeyEncipherment, "keyEncipherment"),
        (X509KeyUsageFlags.DataEncipherment, "dataEncipherment"),
        (X509KeyUsageFlags.KeyAgreement, "keyAgreement"),
        (X509KeyUsageFlags.KeyCertSign, "keyCertSign"),
        (X509KeyUsageFlags.CrlSign, "cRLSign"),
        (X509KeyUsageFlags.EncipherOnly, "encipherOnly"),
        (X509KeyUsageFlags.DecipherOnly, "decipherOnly"),
    ];

    private static readonly Dictionary<string, string> ExtendedKeyUsageNames = new(StringComparer.Ordinal)
    {
        ["1.3.6.1.5.5.7.3.1"] = "serverAuth",
        ["1.3.6.1.5.5.7.3.2"] = "clientAuth",
        ["1.3.6.1.5.5.7.3.3"] = "codeSigning",
        ["1.3.6.1.5.5.7.3.4"] = "emailProtection",
        ["1.3.6.1.5.5.7.3.8"] = "timeStamping",
        ["1.3.6.1.5.5.7.3.9"] = "OCSPSigning",
        ["2.5.29.37.0"] = "anyExtendedKeyUsage",
    };

    /// <summary>Describes a certificate as a <see cref="CryptoAsset"/>.</summary>
    /// <param name="certificate">The certificate. It is not disposed and not kept.</param>
    /// <param name="location">Where the certificate was found. Its resource ID becomes the asset ID.</param>
    /// <param name="name">The display name; when null or blank, the subject common name, else the SHA-256 thumbprint.</param>
    /// <returns>A <see cref="CryptoAssetKind.Certificate"/> asset with its details and its two algorithms.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="certificate"/> or <paramref name="location"/> is null.</exception>
    /// <exception cref="CryptographicException">The certificate structure cannot be read.</exception>
    public static CryptoAsset Inspect(X509Certificate2 certificate, AssetLocation location, string? name = null)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(location);

        var details = ReadDetails(certificate);
        return new CryptoAsset
        {
            Id = location.ResourceId,
            Kind = CryptoAssetKind.Certificate,
            Name = !string.IsNullOrWhiteSpace(name) ? name : ReadCommonName(certificate) ?? details.Sha256Thumbprint,
            Location = location,
            Algorithms = ReadAlgorithms(certificate),
            Certificate = details,
        };
    }

    /// <summary>Describes an encoded certificate as a <see cref="CryptoAsset"/>.</summary>
    /// <param name="encodedCertificate">The certificate as DER or PEM bytes.</param>
    /// <param name="location">Where the certificate was found. Its resource ID becomes the asset ID.</param>
    /// <param name="name">The display name; when null or blank, the subject common name, else the SHA-256 thumbprint.</param>
    /// <returns>A <see cref="CryptoAssetKind.Certificate"/> asset with its details and its two algorithms.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="location"/> is null.</exception>
    /// <exception cref="CryptographicException">The bytes are not a certificate.</exception>
    public static CryptoAsset Inspect(ReadOnlySpan<byte> encodedCertificate, AssetLocation location, string? name = null)
    {
        ArgumentNullException.ThrowIfNull(location);

        using var certificate = Load(encodedCertificate);
        return Inspect(certificate, location, name);
    }

    /// <summary>Reads the details of a certificate.</summary>
    /// <param name="certificate">The certificate. It is not disposed and not kept.</param>
    /// <returns>The details. Dates are UTC and hex strings are upper-case.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="certificate"/> is null.</exception>
    /// <exception cref="CryptographicException">The certificate structure cannot be read.</exception>
    public static CertificateDetails ReadDetails(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);

        var isCertificateAuthority = false;
        int? pathLength = null;
        IReadOnlyList<string> subjectAlternativeNames = [];
        IReadOnlyList<string> keyUsages = [];
        IReadOnlyList<string> extendedKeyUsages = [];
        (DateTimeOffset NotBefore, DateTimeOffset NotAfter) validity;

        try
        {
            validity = CertificateAsn.ReadValidity(certificate.RawDataMemory);
            foreach (var extension in certificate.Extensions)
            {
                switch (extension.Oid?.Value)
                {
                    case BasicConstraintsOid:
                        var constraints = new X509BasicConstraintsExtension(extension, extension.Critical);
                        isCertificateAuthority = constraints.CertificateAuthority;
                        pathLength = constraints.HasPathLengthConstraint ? constraints.PathLengthConstraint : null;
                        break;
                    case LegacyBasicConstraintsOid:
                        (isCertificateAuthority, pathLength) = ReadLegacyBasicConstraints(extension.RawData);
                        break;
                    case SubjectAlternativeNameOid:
                        subjectAlternativeNames = ReadSubjectAlternativeNames(new X509SubjectAlternativeNameExtension(extension.RawData, extension.Critical));
                        break;
                    case KeyUsageOid:
                        keyUsages = ReadKeyUsages(new X509KeyUsageExtension(extension, extension.Critical).KeyUsages);
                        break;
                    case ExtendedKeyUsageOid:
                        extendedKeyUsages = ReadExtendedKeyUsages(new X509EnhancedKeyUsageExtension(extension, extension.Critical));
                        break;
                    default:
                        break;
                }
            }
        }
        catch (AsnContentException ex)
        {
            throw new CryptographicException("The certificate structure is malformed.", ex);
        }

        return new CertificateDetails
        {
            Subject = certificate.Subject,
            Issuer = certificate.Issuer,
            SerialNumber = SerialNumberHex(certificate),
            Sha256Thumbprint = Convert.ToHexString(SHA256.HashData(certificate.RawDataMemory.Span)),
            Sha1Thumbprint = certificate.Thumbprint,
            NotBefore = validity.NotBefore,
            NotAfter = validity.NotAfter,
            IsCertificateAuthority = isCertificateAuthority,
            PathLengthConstraint = pathLength,
            IsSelfIssued = certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData),
            SubjectAlternativeNames = subjectAlternativeNames,
            KeyUsages = keyUsages,
            ExtendedKeyUsages = extendedKeyUsages,
        };
    }

    /// <summary>Reads the algorithms of a certificate from its encoded structures.</summary>
    /// <param name="certificate">The certificate. It is not disposed and not kept.</param>
    /// <returns>Exactly two entries: the <see cref="AlgorithmRole.PublicKey"/> use, then the <see cref="AlgorithmRole.Signature"/> use.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="certificate"/> is null.</exception>
    /// <exception cref="CryptographicException">The certificate structure cannot be read.</exception>
    public static IReadOnlyList<AlgorithmUse> ReadAlgorithms(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);

        try
        {
            return CertificateAsn.ReadAlgorithms(certificate.RawDataMemory);
        }
        catch (AsnContentException ex)
        {
            throw new CryptographicException("The certificate structure is malformed.", ex);
        }
    }

    private static X509Certificate2 Load(ReadOnlySpan<byte> encoded)
    {
        // The loader reads DER only, so look for a PEM block first. A DER certificate never contains one.
        var text = System.Text.Encoding.ASCII.GetString(encoded);
        if (PemEncoding.TryFind(text, out var fields)
            && (text.AsSpan(fields.Label).SequenceEqual("CERTIFICATE") || text.AsSpan(fields.Label).SequenceEqual("X509 CERTIFICATE")))
        {
            try
            {
                return X509CertificateLoader.LoadCertificate(Convert.FromBase64String(text[fields.Base64Data]));
            }
            catch (FormatException ex)
            {
                throw new CryptographicException("The PEM certificate data is not valid base64.", ex);
            }
        }

        return X509CertificateLoader.LoadCertificate(encoded);
    }


    private static (bool IsCertificateAuthority, int? PathLength) ReadLegacyBasicConstraints(byte[] encoded)
    {
        // The pre-RFC 2459 extension 2.5.29.10 is SEQUENCE { subjectType BIT STRING { cA(0), endEntity(1) }, pathLenConstraint INTEGER OPTIONAL, ... }.
        var sequence = new AsnReader(encoded, AsnEncodingRules.BER).ReadSequence();
        var subjectType = sequence.ReadBitString(out _);
        var isCertificateAuthority = subjectType.Length > 0 && (subjectType[0] & 0x80) != 0;

        int? pathLength = null;
        if (sequence.HasData && sequence.PeekTag().HasSameClassAndValue(Asn1Tag.Integer)
            && sequence.TryReadInt32(out var value))
        {
            pathLength = value;
        }

        return (isCertificateAuthority, pathLength);
    }

    private static string SerialNumberHex(X509Certificate2 certificate)
    {
        // DER pads a serial number whose high bit is set with a zero byte; that byte is not part of the number.
        var bytes = certificate.SerialNumberBytes.Span;
        if (bytes.Length > 1 && bytes[0] == 0 && (bytes[1] & 0x80) != 0)
        {
            bytes = bytes[1..];
        }

        return Convert.ToHexString(bytes);
    }

    private static string? ReadCommonName(X509Certificate2 certificate)
    {
        foreach (var rdn in certificate.SubjectName.EnumerateRelativeDistinguishedNames())
        {
            if (!rdn.HasMultipleElements && rdn.GetSingleElementType().Value == CommonNameOid)
            {
                var value = rdn.GetSingleElementValue();
                if (!string.IsNullOrWhiteSpace(value))
                {
                    return value;
                }
            }
        }

        return null;
    }

    private static List<string> ReadSubjectAlternativeNames(X509SubjectAlternativeNameExtension extension)
    {
        var names = new List<string>();
        foreach (var dns in extension.EnumerateDnsNames())
        {
            names.Add("DNS:" + dns);
        }

        foreach (var address in extension.EnumerateIPAddresses())
        {
            names.Add("IP:" + address);
        }

        names.Sort(StringComparer.Ordinal);
        return names;
    }

    private static List<string> ReadKeyUsages(X509KeyUsageFlags flags)
    {
        var usages = new List<string>();
        foreach (var (flag, name) in KeyUsageNames)
        {
            if ((flags & flag) != 0)
            {
                usages.Add(name);
            }
        }

        return usages;
    }

    private static List<string> ReadExtendedKeyUsages(X509EnhancedKeyUsageExtension extension)
    {
        var usages = new List<string>();
        foreach (var oid in extension.EnhancedKeyUsages)
        {
            var value = oid.Value ?? string.Empty;
            usages.Add(ExtendedKeyUsageNames.TryGetValue(value, out var name) ? name : value);
        }

        return usages;
    }
}

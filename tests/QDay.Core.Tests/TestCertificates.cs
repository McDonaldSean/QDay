// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace QDay.Core.Tests;

/// <summary>What a generated test certificate should contain.</summary>
internal sealed class CertificateOptions
{
    public string Subject { get; init; } = "CN=QDay Test";

    /// <summary>
    /// Gets the subject as an encoded name, used instead of <see cref="Subject"/> when set. The text form of a name is read differently on
    /// Windows and Linux for some names, such as one part with several values (<c>CN=a+O=b</c>); the encoded form is the same everywhere.
    /// </summary>
    public X500DistinguishedName? SubjectName { get; init; }

    public DateTimeOffset NotBefore { get; init; } = new(2024, 1, 1, 0, 0, 0, TimeSpan.Zero);

    public DateTimeOffset NotAfter { get; init; } = new(2034, 1, 1, 0, 0, 0, TimeSpan.Zero);

    /// <summary>Gets the signature hash. RSA-PSS and ECDSA use it as well.</summary>
    public HashAlgorithmName Hash { get; init; } = HashAlgorithmName.SHA256;

    /// <summary>Gets a value indicating whether an RSA signature uses RSASSA-PSS instead of PKCS #1 v1.5.</summary>
    public bool UsePss { get; init; }

    /// <summary>Gets a value indicating whether to add a BasicConstraints extension (always added when <see cref="PathLength"/> is set).</summary>
    public bool IsCertificateAuthority { get; init; }

    public int? PathLength { get; init; }

    public IReadOnlyList<string> DnsNames { get; init; } = [];

    public IReadOnlyList<IPAddress> IpAddresses { get; init; } = [];

    public X509KeyUsageFlags? KeyUsages { get; init; }

    public IReadOnlyList<string> ExtendedKeyUsageOids { get; init; } = [];

    /// <summary>Gets extensions to add as they are, for example one with a legacy OID.</summary>
    public IReadOnlyList<X509Extension> ExtraExtensions { get; init; } = [];

    /// <summary>Gets the big-endian serial number; a fixed default keeps tests deterministic.</summary>
    public byte[] SerialNumber { get; init; } = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];
}

/// <summary>
/// A certificate generated in memory, plus what is needed to sign other certificates with it.
/// <see cref="Certificate"/> carries no private key.
/// </summary>
internal sealed class TestCertificate : IDisposable
{
    private readonly IDisposable? _key;

    private TestCertificate(X509Certificate2 certificate, X509SignatureGenerator generator, IDisposable? key)
    {
        Certificate = certificate;
        Generator = generator;
        _key = key;
    }

    public X509Certificate2 Certificate { get; }

    internal X509SignatureGenerator Generator { get; }

    public static TestCertificate Rsa(int keySizeBits, CertificateOptions? options = null, TestCertificate? issuer = null)
    {
        options ??= new CertificateOptions();
        var rsa = RSA.Create(keySizeBits);
        var padding = options.UsePss ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1;
        var request = new CertificateRequest(SubjectOf(options), rsa, options.Hash, padding);
        return Finish(request, options, issuer, X509SignatureGenerator.CreateForRSA(rsa, padding), rsa);
    }

    public static TestCertificate Ec(ECCurve curve, CertificateOptions? options = null, TestCertificate? issuer = null)
    {
        options ??= new CertificateOptions();
        var ecdsa = ECDsa.Create(curve);
        var request = new CertificateRequest(SubjectOf(options), ecdsa, options.Hash);
        return Finish(request, options, issuer, X509SignatureGenerator.CreateForECDsa(ecdsa), ecdsa);
    }

    /// <summary>
    /// Creates a certificate that carries an arbitrary public key under a chosen algorithm OID, signed by a throwaway RSA key.
    /// It describes algorithms the operating system cannot create, such as ML-DSA or Ed25519.
    /// </summary>
    public static X509Certificate2 WithForeignPublicKey(
        string publicKeyOid,
        byte[] publicKeyBytes,
        byte[]? encodedParameters = null,
        CertificateOptions? options = null)
    {
        options ??= new CertificateOptions();
        var publicKey = new PublicKey(
            new Oid(publicKeyOid),
            new AsnEncodedData(encodedParameters ?? NullParameters),
            new AsnEncodedData(publicKeyBytes));
        var request = new CertificateRequest(SubjectOf(options), publicKey, options.Hash);
        AddExtensions(request, options);

        var signer = SharedSigner.Value;
        lock (SignerGate)
        {
            return request.Create(
                signer.SubjectName,
                signer.Generator,
                options.NotBefore,
                options.NotAfter,
                options.SerialNumber);
        }
    }

    /// <summary>
    /// Creates a certificate with an RSA key whose signature algorithm identifier is the given DER bytes. The signature itself is a real
    /// PKCS #1 v1.5 signature and does not verify against that identifier; only the structure is under test.
    /// </summary>
    public static X509Certificate2 WithSignatureAlgorithmIdentifier(byte[] algorithmIdentifier, CertificateOptions? options = null)
    {
        options ??= new CertificateOptions();
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(SubjectOf(options), rsa, options.Hash, RSASignaturePadding.Pkcs1);
        AddExtensions(request, options);
        var generator = new FixedIdentifierSignatureGenerator(X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1), algorithmIdentifier);
        return request.Create(request.SubjectName, generator, options.NotBefore, options.NotAfter, options.SerialNumber);
    }

    // The platform cannot leave the parameters out, so the default is an ASN.1 NULL. The inspector ignores them for these algorithms.
    private static readonly byte[] NullParameters = [0x05, 0x00];

    public void Dispose()
    {
        Certificate.Dispose();
        _key?.Dispose();
    }

    // One key object is not safe for two threads at once, and test classes run in parallel. Without this, two first uses could each
    // create the key, and one thread then disposed the key the other was signing with: an ObjectDisposedException in an unrelated test.
    private static readonly Lock SignerGate = new();

    private static readonly Lazy<(X500DistinguishedName SubjectName, X509SignatureGenerator Generator)> SharedSigner = new(() =>
    {
        // A throwaway key that signs the certificates whose own key the platform cannot create. It lives for the test run.
        var rsa = RSA.Create(2048);
        return (new X500DistinguishedName("CN=QDay Test Signer"), X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1));
    });

    private static X500DistinguishedName SubjectOf(CertificateOptions options) =>
        options.SubjectName ?? new X500DistinguishedName(options.Subject);

    private static TestCertificate Finish(
        CertificateRequest request,
        CertificateOptions options,
        TestCertificate? issuer,
        X509SignatureGenerator ownGenerator,
        IDisposable key)
    {
        AddExtensions(request, options);

        var issuerName = issuer?.Certificate.SubjectName ?? request.SubjectName;
        var generator = issuer?.Generator ?? ownGenerator;
        var certificate = request.Create(issuerName, generator, options.NotBefore, options.NotAfter, options.SerialNumber);
        return new TestCertificate(certificate, ownGenerator, key);
    }

    private static void AddExtensions(CertificateRequest request, CertificateOptions options)
    {
        foreach (var extension in options.ExtraExtensions)
        {
            request.CertificateExtensions.Add(extension);
        }

        if (options.IsCertificateAuthority || options.PathLength is not null)
        {
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(
                options.IsCertificateAuthority,
                options.PathLength is not null,
                options.PathLength ?? 0,
                critical: true));
        }

        if (options.KeyUsages is { } usages)
        {
            request.CertificateExtensions.Add(new X509KeyUsageExtension(usages, critical: true));
        }

        if (options.ExtendedKeyUsageOids.Count > 0)
        {
            var oids = new OidCollection();
            foreach (var oid in options.ExtendedKeyUsageOids)
            {
                oids.Add(new Oid(oid));
            }

            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(oids, critical: false));
        }

        if (options.DnsNames.Count > 0 || options.IpAddresses.Count > 0)
        {
            var names = new SubjectAlternativeNameBuilder();
            foreach (var dns in options.DnsNames)
            {
                names.AddDnsName(dns);
            }

            foreach (var ip in options.IpAddresses)
            {
                names.AddIpAddress(ip);
            }

            request.CertificateExtensions.Add(names.Build());
        }
    }
}

/// <summary>Signs like its inner generator but reports a chosen signature algorithm identifier.</summary>
internal sealed class FixedIdentifierSignatureGenerator(X509SignatureGenerator inner, byte[] algorithmIdentifier) : X509SignatureGenerator
{
    public override byte[] GetSignatureAlgorithmIdentifier(HashAlgorithmName hashAlgorithm) => algorithmIdentifier;

    public override byte[] SignData(byte[] data, HashAlgorithmName hashAlgorithm) => inner.SignData(data, hashAlgorithm);

    protected override PublicKey BuildPublicKey() => inner.PublicKey;
}

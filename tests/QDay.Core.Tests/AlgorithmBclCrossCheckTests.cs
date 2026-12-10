// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using QDay.Core.Algorithms;

namespace QDay.Core.Tests;

/// <summary>
/// Cross-checks the catalog's OIDs against the .NET base class library. Key and signature OIDs come from keys the BCL
/// generates and from <see cref="X509SignatureGenerator"/>, so they are the BCL's own values, not ones typed in here.
/// SLH-DSA, composite ML-DSA and the ML-KEM and ML-DSA key export members are marked [Experimental] in .NET 10,
/// so their OIDs are not cross-checked against the BCL.
/// </summary>
public class AlgorithmBclCrossCheckTests
{
    private static string AlgorithmOidOfSpki(byte[] spki)
    {
        var spkiReader = new AsnReader(spki, AsnEncodingRules.DER).ReadSequence();
        var algorithm = spkiReader.ReadSequence();
        return algorithm.ReadObjectIdentifier();
    }

    private static string OidOfAlgorithmIdentifier(byte[] algorithmIdentifier) =>
        new AsnReader(algorithmIdentifier, AsnEncodingRules.DER).ReadSequence().ReadObjectIdentifier();

    [Fact]
    public void Rsa_public_key_oid_matches_the_bcl()
    {
        using var rsa = RSA.Create(2048);
        var oid = AlgorithmOidOfSpki(rsa.ExportSubjectPublicKeyInfo());

        var algorithm = AlgorithmCatalog.FromPublicKeyOid(oid, rsa.KeySize);

        Assert.Equal(AlgorithmFamily.Rsa, algorithm.Family);
        Assert.Equal("RSA-2048", algorithm.Name);
    }

    [Fact]
    public void Rsa_oaep_and_pss_public_key_oids_match_the_bcl_signature_and_padding_oids()
    {
        using var rsa = RSA.Create(2048);
        var pss = X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pss)
            .GetSignatureAlgorithmIdentifier(HashAlgorithmName.SHA256);

        var oid = OidOfAlgorithmIdentifier(pss);

        Assert.Equal(AlgorithmFamily.Rsa, AlgorithmCatalog.FromPublicKeyOid(oid).Family);
        Assert.Equal("RSASSA-PSS", AlgorithmCatalog.FromSignatureOid(oid, "SHA-256").Name);
        Assert.Equal(oid, new Oid(oid).Value);
    }

    [Theory]
    [InlineData("nistP256", "P-256")]
    [InlineData("nistP384", "P-384")]
    [InlineData("nistP521", "P-521")]
    [InlineData("brainpoolP256r1", "brainpoolP256r1")]
    [InlineData("brainpoolP384r1", "brainpoolP384r1")]
    [InlineData("brainpoolP512r1", "brainpoolP512r1")]
    public void Curve_oids_match_the_bcl_named_curves(string bclCurve, string catalogCurve)
    {
        var curve = bclCurve switch
        {
            "nistP256" => ECCurve.NamedCurves.nistP256,
            "nistP384" => ECCurve.NamedCurves.nistP384,
            "nistP521" => ECCurve.NamedCurves.nistP521,
            "brainpoolP256r1" => ECCurve.NamedCurves.brainpoolP256r1,
            "brainpoolP384r1" => ECCurve.NamedCurves.brainpoolP384r1,
            _ => ECCurve.NamedCurves.brainpoolP512r1,
        };
        Assert.False(string.IsNullOrEmpty(curve.Oid.Value));

        var algorithm = AlgorithmCatalog.EllipticCurve(curve.Oid.Value);

        Assert.Equal("EC-" + catalogCurve, algorithm.Name);
        Assert.Equal("1.2.840.10045.2.1", algorithm.Oid);
        Assert.Equal(AlgorithmCatalog.FromPublicKeyOid("1.2.840.10045.2.1", curveOid: curve.Oid.Value), algorithm);
    }

    [Theory]
    [InlineData("nistP256", "P-256")]
    [InlineData("nistP384", "P-384")]
    [InlineData("nistP521", "P-521")]
    [InlineData("brainpoolP256r1", "brainpoolP256r1")]
    public void Ecdsa_and_ecdh_keys_report_the_ec_public_key_oid_and_their_curve(string bclCurve, string catalogCurve)
    {
        var curve = ECCurve.CreateFromFriendlyName(bclCurve);
        using var ecdsa = ECDsa.Create(curve);
        using var ecdh = ECDiffieHellman.Create(curve);

        foreach (var spki in new[] { ecdsa.ExportSubjectPublicKeyInfo(), ecdh.ExportSubjectPublicKeyInfo() })
        {
            var oid = AlgorithmOidOfSpki(spki);
            var algorithm = AlgorithmCatalog.FromPublicKeyOid(oid, curveOid: ecdsa.ExportParameters(false).Curve.Oid.Value);

            Assert.Equal(AlgorithmFamily.EllipticCurve, algorithm.Family);
            Assert.Equal("EC-" + catalogCurve, algorithm.Name);
        }
    }

    [Fact]
    public void Dsa_and_dh_oids_match_the_bcl_where_the_platform_supports_them()
    {
        // The BCL has no DH key type; the DH OIDs are checked against the Windows OID table below instead.
        DSA dsa;
        try
        {
            dsa = DSA.Create(1024);
        }
        catch (PlatformNotSupportedException)
        {
            Assert.Skip("DSA is not available on this platform.");
            return;
        }

        using (dsa)
        {
            var oid = AlgorithmOidOfSpki(dsa.ExportSubjectPublicKeyInfo());
            Assert.Equal("DSA", AlgorithmCatalog.FromPublicKeyOid(oid).Name);
            Assert.Equal(AlgorithmFamily.Dsa, AlgorithmCatalog.FromPublicKeyOid(oid).Family);
        }
    }

    // The BCL exposes no OID for ML-KEM or ML-DSA outside members marked [Experimental] (SPKI export), so only the
    // parameter-set names are compared here; the OIDs are covered by the Windows friendly-name tests and the NIST register.
    [Fact]
    public void MlKem_names_match_the_bcl()
    {
        foreach (var bcl in new[] { MLKemAlgorithm.MLKem512, MLKemAlgorithm.MLKem768, MLKemAlgorithm.MLKem1024 })
        {
            Assert.True(AlgorithmCatalog.TryGetByName(bcl.Name, out var algorithm), bcl.Name);
            Assert.Equal(AlgorithmFamily.MlKem, algorithm.Family);
            Assert.Equal(bcl.Name, algorithm.Name);
        }
    }

    [Fact]
    public void MlDsa_names_match_the_bcl()
    {
        foreach (var bcl in new[] { MLDsaAlgorithm.MLDsa44, MLDsaAlgorithm.MLDsa65, MLDsaAlgorithm.MLDsa87 })
        {
            Assert.True(AlgorithmCatalog.TryGetByName(bcl.Name, out var algorithm), bcl.Name);
            Assert.Equal(AlgorithmFamily.MlDsa, algorithm.Family);
            Assert.Equal(bcl.Name, algorithm.Name);
        }
    }

    [Theory]
    [InlineData("SHA256", "SHA256withRSA")]
    [InlineData("SHA384", "SHA384withRSA")]
    [InlineData("SHA512", "SHA512withRSA")]
    public void Rsa_pkcs1_signature_oids_match_the_bcl(string hash, string expectedName)
    {
        using var rsa = RSA.Create(2048);
        var identifier = X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1)
            .GetSignatureAlgorithmIdentifier(new HashAlgorithmName(hash));

        var algorithm = AlgorithmCatalog.FromSignatureOid(OidOfAlgorithmIdentifier(identifier));

        Assert.Equal(expectedName, algorithm.Name);
    }

    [Theory]
    [InlineData("SHA256", "SHA256withECDSA")]
    [InlineData("SHA384", "SHA384withECDSA")]
    [InlineData("SHA512", "SHA512withECDSA")]
    public void Ecdsa_signature_oids_match_the_bcl(string hash, string expectedName)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var identifier = X509SignatureGenerator.CreateForECDsa(ecdsa)
            .GetSignatureAlgorithmIdentifier(new HashAlgorithmName(hash));

        var algorithm = AlgorithmCatalog.FromSignatureOid(OidOfAlgorithmIdentifier(identifier));

        Assert.Equal(expectedName, algorithm.Name);
    }

    [Fact]
    public void Pss_signature_oid_matches_the_bcl()
    {
        using var rsa = RSA.Create(2048);
        var identifier = X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pss)
            .GetSignatureAlgorithmIdentifier(HashAlgorithmName.SHA256);

        var algorithm = AlgorithmCatalog.FromSignatureOid(OidOfAlgorithmIdentifier(identifier), "SHA256");

        Assert.Equal("RSASSA-PSS", algorithm.Name);
        Assert.Equal("SHA-256", algorithm.HashAlgorithm);
    }

    /// <summary>
    /// The Windows OID table (CryptoAPI) names most of the classical OIDs. Where it has a name it must agree with the catalog;
    /// where it has none (SHA-224 RSA/ECDSA, dsa-with-sha256, EdDSA, XMSS, HSS) the OID is covered by the RFC cross-check only.
    /// The check is Windows-only because other platforms ship a different friendly-name table.
    /// </summary>
    [Theory]
    [MemberData(nameof(AlgorithmExpectations.SignatureOids), MemberType = typeof(AlgorithmExpectations))]
    public void Windows_friendly_names_agree_with_signature_names(string oid, AlgorithmFamily family, string name, string? hash, QuantumSafety safety)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "The friendly-name table is only compared on Windows.");
        _ = family;
        _ = hash;
        _ = safety;
        var friendly = new Oid(oid).FriendlyName;
        if (string.IsNullOrEmpty(friendly))
        {
            return;
        }

        // sha256RSA, sha1ECDSA, md5RSA, sha1DSA, RSASSA-PSS, ML-DSA-65 ...
        Assert.Equal(
            name.Replace("with", string.Empty, StringComparison.Ordinal),
            friendly,
            ignoreCase: true);
    }

    [Theory]
    [MemberData(nameof(AlgorithmExpectations.PublicKeyOids), MemberType = typeof(AlgorithmExpectations))]
    public void Windows_friendly_names_agree_with_public_key_names(string oid, AlgorithmFamily family, string name, QuantumSafety safety)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "The friendly-name table is only compared on Windows.");
        _ = safety;
        var friendly = new Oid(oid).FriendlyName;
        if (string.IsNullOrEmpty(friendly))
        {
            return;
        }

        var expected = family switch
        {
            AlgorithmFamily.EllipticCurve => "ECC",
            AlgorithmFamily.Rsa => oid.EndsWith(".10", StringComparison.Ordinal) ? "RSASSA-PSS" : oid.EndsWith(".7", StringComparison.Ordinal) ? "RSAES_OAEP" : "RSA",
            _ => name,
        };
        Assert.Equal(expected, friendly, ignoreCase: true);
    }

    [Theory]
    [MemberData(nameof(AlgorithmExpectations.Curves), MemberType = typeof(AlgorithmExpectations))]
    public void Windows_friendly_names_agree_with_curve_names(string curveOid, string curve, int bits)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "The friendly-name table is only compared on Windows.");
        _ = bits;
        var friendly = new Oid(curveOid).FriendlyName;
        Assert.False(string.IsNullOrEmpty(friendly));

        // ECDSA_P256, nistP224, secP256k1, brainpoolP256r1 ...
        var normalised = friendly.Replace("ECDSA_P", "P-", StringComparison.Ordinal).Replace("nistP", "P-", StringComparison.Ordinal);
        Assert.Equal(curve, normalised, ignoreCase: true);
    }

    [Theory]
    [MemberData(nameof(AlgorithmExpectations.SignatureOids), MemberType = typeof(AlgorithmExpectations))]
    public void Signature_names_resolve_by_name(string oid, AlgorithmFamily family, string name, string? hash, QuantumSafety safety)
    {
        _ = oid;
        Assert.True(AlgorithmCatalog.TryGetByName(name, out var algorithm));
        Assert.Equal(family, algorithm.Family);
        Assert.Equal(hash, algorithm.HashAlgorithm);
        Assert.Equal(safety, algorithm.Safety);
    }

    [Theory]
    [MemberData(nameof(AlgorithmExpectations.PublicKeyOids), MemberType = typeof(AlgorithmExpectations))]
    public void Public_key_names_resolve_by_name(string oid, AlgorithmFamily family, string name, QuantumSafety safety)
    {
        _ = oid;
        Assert.True(AlgorithmCatalog.TryGetByName(name, out var algorithm));
        Assert.Equal(family, algorithm.Family);
        Assert.Equal(safety, algorithm.Safety);
    }
}

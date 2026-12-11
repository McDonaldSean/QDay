// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;

namespace QDay.Core.Algorithms;

/// <summary>Creates and classifies <see cref="CryptoAlgorithm"/> values. This is the only place classification is decided.</summary>
public static class AlgorithmCatalog
{
    /// <summary>Creates an RSA key of the given size.</summary>
    /// <param name="keySizeBits">The modulus size in bits.</param>
    /// <returns>An algorithm named <c>RSA-&lt;size&gt;</c>, with the rsaEncryption OID; it equals <see cref="FromPublicKeyOid"/> called with that OID and size.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="keySizeBits"/> is not positive.</exception>
    public static CryptoAlgorithm Rsa(int keySizeBits)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(keySizeBits, 0);
        return AlgorithmTables.Create("RSA-" + AlgorithmTables.Number(keySizeBits), AlgorithmFamily.Rsa, keySizeBits, null, null, AlgorithmTables.RsaEncryptionOid);
    }

    /// <summary>Creates an elliptic-curve key on a named curve.</summary>
    /// <param name="curveNameOrOid">A curve name (<c>P-256</c>, <c>secp256r1</c>, <c>prime256v1</c>, <c>brainpoolP256r1</c>, ...) or its dotted OID.</param>
    /// <returns>
    /// An algorithm named <c>EC-&lt;curve&gt;</c>. Its <see cref="CryptoAlgorithm.Oid"/> is the id-ecPublicKey OID, whether the curve was given by name or by OID,
    /// so it equals <see cref="FromPublicKeyOid"/> called with that OID and the curve; a curve OID is never stored in <see cref="CryptoAlgorithm.Oid"/>.
    /// A curve the catalog does not list is still classified as vulnerable and keeps the text it was given.
    /// </returns>
    /// <exception cref="ArgumentException"><paramref name="curveNameOrOid"/> is null or empty.</exception>
    public static CryptoAlgorithm EllipticCurve(string curveNameOrOid)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(curveNameOrOid);
        return AlgorithmTables.FromCurve(curveNameOrOid, null, AlgorithmTables.EcPublicKeyOid);
    }

    /// <summary>Creates an AES key of the given size.</summary>
    /// <param name="keySizeBits">128, 192 or 256.</param>
    /// <returns>An algorithm named <c>AES-&lt;size&gt;</c>.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="keySizeBits"/> is not 128, 192 or 256.</exception>
    public static CryptoAlgorithm Aes(int keySizeBits)
    {
        if (keySizeBits is not (128 or 192 or 256))
        {
            throw new ArgumentOutOfRangeException(nameof(keySizeBits), keySizeBits, "AES key sizes are 128, 192 and 256 bits.");
        }

        return AlgorithmTables.Create("AES-" + AlgorithmTables.Number(keySizeBits), AlgorithmFamily.Aes, keySizeBits);
    }

    /// <summary>Resolves the algorithm of a public key from its SubjectPublicKeyInfo algorithm OID.</summary>
    /// <param name="oid">The dotted OID, for example <c>1.2.840.113549.1.1.1</c>.</param>
    /// <param name="keySizeBits">The key size in bits, for RSA, DSA and DH.</param>
    /// <param name="curveOid">The curve OID (or name) from the algorithm parameters, for <c>id-ecPublicKey</c>.</param>
    /// <returns>The algorithm, or one with <see cref="AlgorithmFamily.Unknown"/> when the OID is not recognised.</returns>
    /// <exception cref="ArgumentException"><paramref name="oid"/> is null or empty.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="keySizeBits"/> is not positive.</exception>
    public static CryptoAlgorithm FromPublicKeyOid(string oid, int? keySizeBits = null, string? curveOid = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(oid);
        if (keySizeBits is <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(keySizeBits), keySizeBits, "The key size must be positive.");
        }

        var key = oid.Trim();
        return AlgorithmTables.PublicKeys.TryGetValue(key, out var info)
            ? AlgorithmTables.FromPublicKey(info, keySizeBits, curveOid, key)
            : AlgorithmTables.Unknown(key);
    }

    /// <summary>Resolves a signature scheme from the signature algorithm OID.</summary>
    /// <param name="oid">The dotted OID, for example <c>1.2.840.113549.1.1.11</c>.</param>
    /// <param name="hashAlgorithm">The hash read from the parameters, for RSASSA-PSS. Other schemes imply their hash and ignore it.</param>
    /// <returns>The algorithm, or one with <see cref="AlgorithmFamily.Unknown"/> when the OID is not recognised.</returns>
    /// <exception cref="ArgumentException"><paramref name="oid"/> is null or empty.</exception>
    public static CryptoAlgorithm FromSignatureOid(string oid, string? hashAlgorithm = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(oid);
        var key = oid.Trim();
        return AlgorithmTables.Signatures.TryGetValue(key, out var info)
            ? AlgorithmTables.FromSignature(info, hashAlgorithm, key)
            : AlgorithmTables.Unknown(key);
    }

    /// <summary>Creates an algorithm that QDay does not recognise and that is known only by a name, not by an object identifier. It is never safe.</summary>
    /// <param name="name">The name; leading and trailing white space is removed.</param>
    /// <returns>An algorithm of family <see cref="AlgorithmFamily.Unknown"/> and safety <see cref="QuantumSafety.Unknown"/>, with no <see cref="CryptoAlgorithm.Oid"/>.</returns>
    /// <exception cref="ArgumentException"><paramref name="name"/> is null, empty or white space.</exception>
    public static CryptoAlgorithm Unknown(string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        return new CryptoAlgorithm(name.Trim(), AlgorithmFamily.Unknown, QuantumSafety.Unknown, AlgorithmTables.UnrecognisedReason, null, null, null, null);
    }

    /// <summary>Looks an algorithm up by name, ignoring case.</summary>
    /// <param name="name">A canonical name that needs no size (<c>ML-DSA-65</c>, <c>EC-P-256</c>, <c>SHA256withRSA</c>, ...), an alias (<c>ECDSA</c>, <c>DHE</c>, <c>3DES</c>, ...) or a TLS hybrid group.</param>
    /// <param name="algorithm">The algorithm when found; otherwise <see langword="null"/>.</param>
    /// <returns>
    /// <see langword="true"/> when the name is known; <see langword="false"/> for an unknown name and for a null, empty or white-space one. It never throws.
    /// The result equals the lookup by the OID that maps to the name; when several OIDs map to the name, or none does, <see cref="CryptoAlgorithm.Oid"/> is <see langword="null"/>.
    /// </returns>
    public static bool TryGetByName(string? name, [NotNullWhen(true)] out CryptoAlgorithm? algorithm)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            algorithm = null;
            return false;
        }

        return AlgorithmTables.ByName.TryGetValue(name.Trim(), out algorithm);
    }
}

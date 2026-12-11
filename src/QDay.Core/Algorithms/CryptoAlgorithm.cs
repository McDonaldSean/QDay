// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Core.Algorithms;

/// <summary>
/// A cryptographic algorithm, classified for quantum safety. Instances come only from
/// <see cref="AlgorithmCatalog"/>, and two lookups of the same algorithm are equal.
/// </summary>
public sealed record CryptoAlgorithm
{
    internal CryptoAlgorithm(
        string name,
        AlgorithmFamily family,
        QuantumSafety safety,
        string safetyReason,
        int? keySizeBits,
        string? parameterSet,
        string? hashAlgorithm,
        string? oid)
    {
        Name = name;
        Family = family;
        Safety = safety;
        SafetyReason = safetyReason;
        KeySizeBits = keySizeBits;
        ParameterSet = parameterSet;
        HashAlgorithm = hashAlgorithm;
        Oid = oid;
    }

    /// <summary>Gets the canonical name, for example <c>RSA-2048</c>, <c>EC-P-256</c> or <c>SHA256withRSA</c>.</summary>
    public string Name { get; }

    /// <summary>Gets the algorithm family.</summary>
    public AlgorithmFamily Family { get; }

    /// <summary>Gets the quantum safety of the algorithm.</summary>
    public QuantumSafety Safety { get; }

    /// <summary>Gets one plain sentence explaining <see cref="Safety"/>.</summary>
    public string SafetyReason { get; }

    /// <summary>Gets the key size in bits, when it is known.</summary>
    public int? KeySizeBits { get; }

    /// <summary>Gets the parameter set or curve, for example <c>P-256</c>, <c>ML-DSA-65</c> or <c>Ed25519</c>.</summary>
    public string? ParameterSet { get; }

    /// <summary>Gets the hash algorithm of a signature scheme, for example <c>SHA-256</c>. It is <see langword="null"/> when the scheme has no separate hash or when the hash is not known. The verdict never depends on it.</summary>
    public string? HashAlgorithm { get; }

    /// <summary>
    /// Gets the dotted OID that identifies the algorithm in X.509 structures, when it has exactly one. It is <see langword="null"/> when the algorithm was not identified by an object identifier. It does not depend on how the algorithm was
    /// looked up: <c>RSA-2048</c> carries rsaEncryption, an elliptic-curve key carries id-ecPublicKey (never the curve OID, which is in
    /// <see cref="ParameterSet"/>), and a lookup by name carries the OID the tables map to that name. It is <see langword="null"/> when several OIDs
    /// map to the name (<c>DH</c>) or none does (<c>AES-256</c>, <c>3DES</c>, <c>ChaCha20</c>, <c>EdDSA</c>, the hybrid groups).
    /// </summary>
    public string? Oid { get; }
}

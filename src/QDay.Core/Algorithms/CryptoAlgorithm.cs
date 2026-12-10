// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Core;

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

    /// <summary>Gets the hash algorithm of a signature scheme, for example <c>SHA-256</c>; <see langword="null"/> otherwise.</summary>
    public string? HashAlgorithm { get; }

    /// <summary>
    /// Gets the dotted public-key or signature algorithm OID the algorithm was resolved from, when there was one. It is never a curve OID,
    /// so an elliptic-curve key made from a curve name or curve OID has none.
    /// </summary>
    public string? Oid { get; }
}

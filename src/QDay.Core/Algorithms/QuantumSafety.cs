// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Core.Algorithms;

/// <summary>
/// How well an algorithm holds up against a cryptographically relevant quantum computer.
/// The numbers identify the classes and are not an order. From worst to best the classes are Vulnerable, Unknown, Weakened, Transitional, Safe.
/// </summary>
public enum QuantumSafety
{
    /// <summary>The algorithm is not recognised and needs a human to look at it.</summary>
    Unknown = 0,

    /// <summary>Broken by Shor's algorithm: RSA, DSA, DH, ECDSA, ECDH, EdDSA, X25519 and X448.</summary>
    Vulnerable = 1,

    /// <summary>Security margin reduced by Grover's algorithm: AES-128 and 3DES.</summary>
    Weakened = 2,

    /// <summary>A hybrid of a classical and a post-quantum algorithm.</summary>
    Transitional = 3,

    /// <summary>Post-quantum (ML-KEM, ML-DSA, SLH-DSA, LMS, XMSS) or symmetric with enough margin.</summary>
    Safe = 4,
}

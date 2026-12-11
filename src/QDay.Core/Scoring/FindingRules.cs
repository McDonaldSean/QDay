// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Algorithms;

namespace QDay.Core.Scoring;

/// <summary>The catalog of the rules a finding can come from. The <see cref="FindingEvaluator"/> takes the ID and the title of every finding from it.</summary>
public static class FindingRules
{
    private const string UnrecognisedGuidance = "Review the algorithm by hand. Treat it as vulnerable until it is shown to resist quantum attacks.";

    private const string HybridGuidance = "No urgent action is needed. A hybrid algorithm is a step of the migration: plan the move to a post-quantum algorithm alone when your standards ask for it.";

    // The order of the declarations matters: the static initialisers run in textual order, and All is built from the eight rules, so
    // it comes last and holds no null.

    /// <summary>Gets rule <c>QDAY1001</c>: the public key of a certificate uses a quantum-vulnerable algorithm.</summary>
    public static FindingRule VulnerableCertificateKey { get; } = new(
        "QDAY1001",
        "QuantumVulnerableCertificateKey",
        "Quantum-vulnerable certificate key",
        "The public key of the certificate uses an algorithm that a large quantum computer can break. Whoever recovers the private key can impersonate the subject of the certificate.",
        "Plan to replace the certificate with one whose key uses a post-quantum algorithm such as ML-DSA, or a hybrid of a classical and a post-quantum algorithm, once the certificate authority and the systems that validate the certificate support it. Until then, prefer short validity periods so that the replacement does not have to wait for an expiry date.",
        QuantumSafety.Vulnerable);

    /// <summary>Gets rule <c>QDAY1002</c>: the signature of a certificate uses a quantum-vulnerable algorithm while its key does not.</summary>
    public static FindingRule VulnerableCertificateSignature { get; } = new(
        "QDAY1002",
        "QuantumVulnerableCertificateSignature",
        "Quantum-vulnerable certificate signature",
        "The issuer signed the certificate with an algorithm that a large quantum computer can break, while the key of the certificate itself was not found vulnerable. Whoever recovers the private key of the issuer can forge certificates that chain to the same issuer.",
        "The signature comes from the issuing certificate authority. Ask the issuer for a certificate chain that is signed with a post-quantum or hybrid algorithm, or move to an issuer that offers one, and have the certificate reissued.",
        QuantumSafety.Vulnerable);

    /// <summary>Gets rule <c>QDAY1003</c>: a certificate uses an algorithm that the scanner does not recognise.</summary>
    public static FindingRule UnrecognisedCertificateAlgorithm { get; } = new(
        "QDAY1003",
        "UnrecognisedCertificateAlgorithm",
        "Unrecognised certificate algorithm",
        "The public key or the signature of the certificate uses an algorithm that the scanner does not recognise, so its quantum safety is unknown.",
        UnrecognisedGuidance,
        QuantumSafety.Unknown);

    /// <summary>Gets rule <c>QDAY1004</c>: a certificate uses a hybrid of a classical and a post-quantum algorithm.</summary>
    public static FindingRule HybridCertificateAlgorithm { get; } = new(
        "QDAY1004",
        "HybridCertificateAlgorithm",
        "Hybrid certificate algorithm",
        "The public key or the signature of the certificate uses a hybrid of a classical and a post-quantum algorithm. It stays secure while either part holds.",
        HybridGuidance,
        QuantumSafety.Transitional);

    /// <summary>Gets rule <c>QDAY2001</c>: an asset uses a quantum-vulnerable algorithm.</summary>
    public static FindingRule VulnerableAlgorithm { get; } = new(
        "QDAY2001",
        "QuantumVulnerableAlgorithm",
        "Quantum-vulnerable algorithm",
        "The asset uses an algorithm that a large quantum computer can break. Where the algorithm protects confidentiality (key exchange, encryption, key wrapping), data recorded today can be decrypted later. Where it proves identity, forgery becomes possible.",
        "Move to a post-quantum algorithm (ML-KEM for key establishment, ML-DSA or SLH-DSA for signatures) or to a hybrid of a classical and a post-quantum algorithm. Start with the uses that protect confidentiality, because recorded data is exposed from the day it is recorded.",
        QuantumSafety.Vulnerable);

    /// <summary>Gets rule <c>QDAY2002</c>: an asset uses a symmetric algorithm whose security margin a quantum computer reduces.</summary>
    public static FindingRule WeakenedAlgorithm { get; } = new(
        "QDAY2002",
        "WeakenedAlgorithm",
        "Weakened algorithm",
        "The asset uses a symmetric algorithm whose security margin a quantum computer reduces, for example AES-128 or Triple DES.",
        "Move to AES-256 or another cipher with a 256-bit key.",
        QuantumSafety.Weakened);

    /// <summary>Gets rule <c>QDAY2003</c>: an asset uses an algorithm that the scanner does not recognise.</summary>
    public static FindingRule UnrecognisedAlgorithm { get; } = new(
        "QDAY2003",
        "UnrecognisedAlgorithm",
        "Unrecognised algorithm",
        "The asset uses an algorithm that the scanner does not recognise, so its quantum safety is unknown.",
        UnrecognisedGuidance,
        QuantumSafety.Unknown);

    /// <summary>Gets rule <c>QDAY2004</c>: an asset uses a hybrid of a classical and a post-quantum algorithm.</summary>
    public static FindingRule HybridAlgorithm { get; } = new(
        "QDAY2004",
        "HybridAlgorithm",
        "Hybrid algorithm",
        "The asset uses a hybrid of a classical and a post-quantum algorithm. It stays secure while either part holds.",
        HybridGuidance,
        QuantumSafety.Transitional);

    /// <summary>Gets the eight rules in ascending order of ID. The list cannot be changed.</summary>
    public static IReadOnlyList<FindingRule> All { get; } = Array.AsReadOnly(
    [
        VulnerableCertificateKey,
        VulnerableCertificateSignature,
        UnrecognisedCertificateAlgorithm,
        HybridCertificateAlgorithm,
        VulnerableAlgorithm,
        WeakenedAlgorithm,
        UnrecognisedAlgorithm,
        HybridAlgorithm,
    ]);

    /// <summary>Finds a rule by its ID, comparing ordinally.</summary>
    /// <param name="ruleId">The rule ID, for example <c>QDAY1001</c>.</param>
    /// <returns>The rule, or <see langword="null"/> when the ID is unknown, null or empty.</returns>
    public static FindingRule? Find(string? ruleId)
    {
        if (string.IsNullOrEmpty(ruleId))
        {
            return null;
        }

        foreach (var rule in All)
        {
            if (string.Equals(rule.Id, ruleId, StringComparison.Ordinal))
            {
                return rule;
            }
        }

        return null;
    }
}

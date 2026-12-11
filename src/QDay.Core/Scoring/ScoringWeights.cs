// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Model;

namespace QDay.Core.Scoring;

/// <summary>The points and thresholds the scoring model uses. See <see href="https://github.com/McDonaldSean/QDay/blob/main/docs/scoring.md">docs/scoring.md</see>.</summary>
public sealed record ScoringWeights
{
    /// <summary>Gets the default weights.</summary>
    public static ScoringWeights Default { get; } = new();

    /// <summary>Gets the base points for a quantum-vulnerable algorithm.</summary>
    public int VulnerableAlgorithm { get; init; } = 40;

    /// <summary>Gets the base points for an unrecognised algorithm.</summary>
    public int UnknownAlgorithm { get; init; } = 20;

    /// <summary>Gets the base points for a weakened algorithm.</summary>
    public int WeakenedAlgorithm { get; init; } = 10;

    /// <summary>Gets the base points for a hybrid algorithm.</summary>
    public int TransitionalAlgorithm { get; init; } = 5;

    /// <summary>Gets the points added when the exposure is confidentiality.</summary>
    public int ConfidentialityExposure { get; init; } = 30;

    /// <summary>Gets the points added when the exposure is authentication.</summary>
    public int AuthenticationExposure { get; init; } = 10;

    /// <summary>Gets the points added when the certificate is a certificate authority.</summary>
    public int CertificateAuthority { get; init; } = 15;

    /// <summary>Gets the points added when the certificate is valid beyond the horizon year.</summary>
    public int ValidBeyondHorizon { get; init; } = 15;

    /// <summary>Gets the points added (negative) when the certificate has expired.</summary>
    public int Expired { get; init; } = -30;

    /// <summary>Gets the horizon year: certificates valid past 31 December of this year get <see cref="ValidBeyondHorizon"/>.</summary>
    public int HorizonYear { get; init; } = 2030;

    /// <summary>Gets the lowest score that is <see cref="FindingPriority.Critical"/>.</summary>
    public int CriticalThreshold { get; init; } = 80;

    /// <summary>Gets the lowest score that is <see cref="FindingPriority.High"/>.</summary>
    public int HighThreshold { get; init; } = 60;

    /// <summary>Gets the lowest score that is <see cref="FindingPriority.Medium"/>.</summary>
    public int MediumThreshold { get; init; } = 40;

    /// <summary>Gets the lowest score that is <see cref="FindingPriority.Low"/>.</summary>
    public int LowThreshold { get; init; } = 20;
}

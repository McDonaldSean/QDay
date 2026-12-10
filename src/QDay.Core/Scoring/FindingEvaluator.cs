// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;

namespace QDay.Core;

/// <summary>Turns a <see cref="CryptoAsset"/> into scored <see cref="Finding"/> values. See <c>docs/scoring.md</c>.</summary>
public sealed class FindingEvaluator
{
    private const string DateFormat = "yyyy-MM-dd";

    private readonly ScoringWeights _weights;
    private readonly TimeProvider _timeProvider;

    /// <summary>Initializes a new instance of the <see cref="FindingEvaluator"/> class.</summary>
    /// <param name="weights">The weights to score with; <see cref="ScoringWeights.Default"/> when <see langword="null"/>.</param>
    /// <param name="timeProvider">The clock used to decide whether a certificate has expired; <see cref="TimeProvider.System"/> when <see langword="null"/>.</param>
    public FindingEvaluator(ScoringWeights? weights = null, TimeProvider? timeProvider = null)
    {
        _weights = weights ?? ScoringWeights.Default;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>Evaluates one asset.</summary>
    /// <param name="asset">The asset.</param>
    /// <returns>The findings for the asset, in the order of its algorithm uses; empty when nothing needs attention.</returns>
    public IReadOnlyList<Finding> Evaluate(CryptoAsset asset)
    {
        ArgumentNullException.ThrowIfNull(asset);

        return asset.Kind == CryptoAssetKind.Certificate && asset.Certificate is not null
            ? EvaluateCertificate(asset, asset.Certificate)
            : EvaluateGeneric(asset);
    }

    private static bool IsRelevantForCertificate(AlgorithmUse use) =>
        use.Role is AlgorithmRole.PublicKey or AlgorithmRole.Signature;

    private static AlgorithmUse? FirstWith(IEnumerable<AlgorithmUse> uses, AlgorithmRole role, QuantumSafety safety)
    {
        foreach (var use in uses)
        {
            if (use.Role == role && use.Algorithm.Safety == safety)
            {
                return use;
            }
        }

        return null;
    }

    private static AlgorithmUse? FirstWith(IEnumerable<AlgorithmUse> uses, QuantumSafety safety)
    {
        foreach (var use in uses)
        {
            if (use.Algorithm.Safety == safety)
            {
                return use;
            }
        }

        return null;
    }

    private static string RoleText(AlgorithmRole role) => role switch
    {
        AlgorithmRole.PublicKey => "public key",
        AlgorithmRole.Signature => "signature",
        AlgorithmRole.KeyExchange => "key exchange",
        AlgorithmRole.Encryption => "encryption",
        AlgorithmRole.KeyWrap => "key wrapping",
        AlgorithmRole.Integrity => "integrity protection",
        _ => "unspecified purpose",
    };

    private static string SafetyText(QuantumSafety safety) => safety switch
    {
        QuantumSafety.Vulnerable => "can be broken by a large quantum computer",
        QuantumSafety.Weakened => "has a reduced security margin against quantum attack",
        QuantumSafety.Transitional => "is a hybrid of a classical and a post-quantum algorithm",
        _ => "is not recognised, so its quantum safety is unknown",
    };

    private static string FormatDate(DateTimeOffset value) =>
        value.UtcDateTime.ToString(DateFormat, CultureInfo.InvariantCulture);

    private static string RuleTitle(string ruleId) => ruleId switch
    {
        "QDAY1001" => "Quantum-vulnerable certificate key",
        "QDAY1002" => "Quantum-vulnerable certificate signature",
        "QDAY1003" => "Unrecognised certificate algorithm",
        "QDAY1004" => "Hybrid certificate algorithm",
        "QDAY2001" => "Quantum-vulnerable algorithm",
        "QDAY2002" => "Weakened algorithm",
        "QDAY2003" => "Unrecognised algorithm",
        _ => "Hybrid algorithm",
    };

    private static string GenericRuleId(QuantumSafety safety) => safety switch
    {
        QuantumSafety.Vulnerable => "QDAY2001",
        QuantumSafety.Weakened => "QDAY2002",
        QuantumSafety.Unknown => "QDAY2003",
        _ => "QDAY2004",
    };

    private static ExposureType ExposureFor(AlgorithmRole role) => role switch
    {
        AlgorithmRole.KeyExchange or AlgorithmRole.Encryption or AlgorithmRole.KeyWrap => ExposureType.Confidentiality,
        _ => ExposureType.Authentication,
    };

    private IReadOnlyList<Finding> EvaluateCertificate(CryptoAsset asset, CertificateDetails certificate)
    {
        var uses = asset.Algorithms.Where(IsRelevantForCertificate).ToList();

        string ruleId;
        AlgorithmUse? trigger;
        int basePoints;
        string baseName;

        if ((trigger = FirstWith(uses, AlgorithmRole.PublicKey, QuantumSafety.Vulnerable)) is not null)
        {
            ruleId = "QDAY1001";
            basePoints = _weights.VulnerableAlgorithm;
            baseName = nameof(ScoringWeights.VulnerableAlgorithm);
        }
        else if ((trigger = FirstWith(uses, AlgorithmRole.Signature, QuantumSafety.Vulnerable)) is not null)
        {
            ruleId = "QDAY1002";
            basePoints = _weights.VulnerableAlgorithm;
            baseName = nameof(ScoringWeights.VulnerableAlgorithm);
        }
        else if ((trigger = FirstWith(uses, QuantumSafety.Unknown)) is not null)
        {
            ruleId = "QDAY1003";
            basePoints = _weights.UnknownAlgorithm;
            baseName = nameof(ScoringWeights.UnknownAlgorithm);
        }
        else if ((trigger = FirstWith(uses, QuantumSafety.Transitional)) is not null)
        {
            ruleId = "QDAY1004";
            basePoints = _weights.TransitionalAlgorithm;
            baseName = nameof(ScoringWeights.TransitionalAlgorithm);
        }
        else
        {
            return [];
        }

        var safety = trigger.Algorithm.Safety;
        var algorithmName = trigger.Algorithm.Name;
        var notAfter = certificate.NotAfter.ToUniversalTime();
        var now = _timeProvider.GetUtcNow();
        var expired = notAfter < now;

        var factors = new List<ScoreFactor>
        {
            new()
            {
                Name = baseName,
                Points = basePoints,
                Reason = $"The {RoleText(trigger.Role)} algorithm {algorithmName} {SafetyText(safety)}.",
            },
            new()
            {
                Name = nameof(ScoringWeights.AuthenticationExposure),
                Points = _weights.AuthenticationExposure,
                Reason = "A certificate is used to prove identity, so a broken key allows impersonation.",
            },
        };

        if (certificate.IsCertificateAuthority)
        {
            factors.Add(new ScoreFactor
            {
                Name = nameof(ScoringWeights.CertificateAuthority),
                Points = _weights.CertificateAuthority,
                Reason = "The certificate is a certificate authority, so a broken key could be used to issue other certificates.",
            });
        }

        if (ExtendsPastHorizon(notAfter))
        {
            factors.Add(new ScoreFactor
            {
                Name = nameof(ScoringWeights.ValidBeyondHorizon),
                Points = _weights.ValidBeyondHorizon,
                Reason = string.Create(
                    CultureInfo.InvariantCulture,
                    $"The certificate is valid until {FormatDate(notAfter)}, after the end of {_weights.HorizonYear}."),
            });
        }

        if (expired)
        {
            factors.Add(new ScoreFactor
            {
                Name = nameof(ScoringWeights.Expired),
                Points = _weights.Expired,
                Reason = $"The certificate expired on {FormatDate(notAfter)}.",
            });
        }

        var score = ScoreOf(factors);
        var description = string.Create(
            CultureInfo.InvariantCulture,
            $"The certificate '{asset.Name}' uses {algorithmName} as its {RoleText(trigger.Role)}, which {SafetyText(safety)}. It {(expired ? "expired" : "expires")} on {FormatDate(notAfter)}{(certificate.IsCertificateAuthority ? " and is a certificate authority" : string.Empty)}.");

        return
        [
            new Finding
            {
                Id = $"{ruleId}/{asset.Id}",
                RuleId = ruleId,
                Title = $"{RuleTitle(ruleId)}: {asset.Name}",
                Description = description,
                AssetId = asset.Id,
                Algorithm = trigger,
                Safety = safety,
                Exposure = ExposureType.Authentication,
                Remediability = asset.Remediability,
                Score = score,
                Priority = PriorityOf(score),
                Factors = factors,
            },
        ];
    }

    private List<Finding> EvaluateGeneric(CryptoAsset asset)
    {
        var findings = new List<Finding>();
        var sharedRoles = RolesUsedMoreThanOnce(asset);
        var ids = new HashSet<string>(StringComparer.Ordinal);

        foreach (var use in asset.Algorithms)
        {
            var safety = use.Algorithm.Safety;
            if (safety == QuantumSafety.Safe)
            {
                continue;
            }

            var ruleId = GenericRuleId(safety);
            var (baseName, basePoints) = safety switch
            {
                QuantumSafety.Vulnerable => (nameof(ScoringWeights.VulnerableAlgorithm), _weights.VulnerableAlgorithm),
                QuantumSafety.Weakened => (nameof(ScoringWeights.WeakenedAlgorithm), _weights.WeakenedAlgorithm),
                QuantumSafety.Unknown => (nameof(ScoringWeights.UnknownAlgorithm), _weights.UnknownAlgorithm),
                _ => (nameof(ScoringWeights.TransitionalAlgorithm), _weights.TransitionalAlgorithm),
            };

            var exposure = ExposureFor(use.Role);
            var confidentiality = exposure == ExposureType.Confidentiality;
            var algorithmName = use.Algorithm.Name;
            var roleText = RoleText(use.Role);

            var factors = new List<ScoreFactor>
            {
                new()
                {
                    Name = baseName,
                    Points = basePoints,
                    Reason = $"The {roleText} algorithm {algorithmName} {SafetyText(safety)}.",
                },
                new()
                {
                    Name = confidentiality
                        ? nameof(ScoringWeights.ConfidentialityExposure)
                        : nameof(ScoringWeights.AuthenticationExposure),
                    Points = confidentiality ? _weights.ConfidentialityExposure : _weights.AuthenticationExposure,
                    Reason = confidentiality
                        ? "Data protected this way can be recorded now and decrypted later."
                        : "A broken algorithm here allows forgery or impersonation, but not decryption of recorded data.",
                },
            };

            var score = ScoreOf(factors);
            findings.Add(new Finding
            {
                Id = UniqueId($"{ruleId}/{asset.Id}/{use.Role}", sharedRoles.Contains((ruleId, use.Role)), ids, algorithmName),
                RuleId = ruleId,
                Title = $"{RuleTitle(ruleId)}: {asset.Name}",
                Description = $"'{asset.Name}' uses {algorithmName} for {roleText}, which {SafetyText(safety)}.",
                AssetId = asset.Id,
                Algorithm = use,
                Safety = safety,
                Exposure = exposure,
                Remediability = asset.Remediability,
                Score = score,
                Priority = PriorityOf(score),
                Factors = factors,
            });
        }

        return findings;
    }

    private static HashSet<(string RuleId, AlgorithmRole Role)> RolesUsedMoreThanOnce(CryptoAsset asset)
    {
        var seen = new HashSet<(string, AlgorithmRole)>();
        var repeated = new HashSet<(string RuleId, AlgorithmRole Role)>();
        foreach (var use in asset.Algorithms)
        {
            if (use.Algorithm.Safety != QuantumSafety.Safe && !seen.Add((GenericRuleId(use.Algorithm.Safety), use.Role)))
            {
                repeated.Add((GenericRuleId(use.Algorithm.Safety), use.Role));
            }
        }

        return repeated;
    }

    // Two uses of the same role under the same rule would share an ID, so the algorithm name is added for them
    // (and a counter in the rare case that the same algorithm is listed twice).
    private static string UniqueId(string id, bool roleIsShared, HashSet<string> ids, string algorithmName)
    {
        var candidate = roleIsShared ? id + "/" + algorithmName : id;

        var unique = candidate;
        for (var n = 2; !ids.Add(unique); n++)
        {
            unique = string.Create(CultureInfo.InvariantCulture, $"{candidate}#{n}");
        }

        return unique;
    }

    private bool ExtendsPastHorizon(DateTimeOffset notAfterUtc)
    {
        // "After 31 December of HorizonYear" means on or after 1 January of the next year.
        if (_weights.HorizonYear >= DateTime.MaxValue.Year || _weights.HorizonYear < DateTime.MinValue.Year)
        {
            return _weights.HorizonYear < DateTime.MinValue.Year;
        }

        var start = new DateTimeOffset(_weights.HorizonYear + 1, 1, 1, 0, 0, 0, TimeSpan.Zero);
        return notAfterUtc >= start;
    }

    private static int ScoreOf(List<ScoreFactor> factors)
    {
        long sum = 0;
        foreach (var factor in factors)
        {
            sum += factor.Points;
        }

        return (int)Math.Clamp(sum, 0L, 100L);
    }

    private FindingPriority PriorityOf(int score) =>
        score >= _weights.CriticalThreshold ? FindingPriority.Critical
        : score >= _weights.HighThreshold ? FindingPriority.High
        : score >= _weights.MediumThreshold ? FindingPriority.Medium
        : score >= _weights.LowThreshold ? FindingPriority.Low
        : FindingPriority.Info;
}

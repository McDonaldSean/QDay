// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;

using QDay.Core.Algorithms;
using QDay.Core.Model;
using QDay.Core.Scoring;

namespace QDay.Core.Tests;

public class FindingEvaluatorTests
{
    private static readonly DateTimeOffset Now = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset FarFuture = new(2040, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset NearFuture = new(2028, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static CryptoAlgorithm Named(string name)
    {
        Assert.True(AlgorithmCatalog.TryGetByName(name, out var algorithm), name);
        return algorithm;
    }

    private static CryptoAlgorithm Unknown() => AlgorithmCatalog.FromPublicKeyOid("1.2.3.4.5");

    private static readonly CryptoAlgorithm Rsa = AlgorithmCatalog.Rsa(2048);
    private static readonly CryptoAlgorithm Safe = Named("ML-DSA-65");
    private static readonly CryptoAlgorithm Hybrid = Named("X25519MLKEM768");

    private static AlgorithmUse Use(CryptoAlgorithm algorithm, AlgorithmRole role) =>
        new() { Algorithm = algorithm, Role = role };

    private static CryptoAsset Certificate(
        CryptoAlgorithm key,
        CryptoAlgorithm signature,
        DateTimeOffset? notAfter = null,
        bool isCa = false,
        Remediability remediability = Remediability.CustomerControlled) => new()
        {
            Id = "cert-1",
            Kind = CryptoAssetKind.Certificate,
            Name = "web-cert",
            Location = AssetLocation.Local("cert-1"),
            Algorithms = [Use(key, AlgorithmRole.PublicKey), Use(signature, AlgorithmRole.Signature)],
            Remediability = remediability,
            Certificate = new CertificateDetails
            {
                Subject = "CN=web-cert",
                Issuer = "CN=issuer",
                SerialNumber = "01",
                Sha256Thumbprint = "AA",
                Sha1Thumbprint = "BB",
                NotBefore = new DateTimeOffset(2024, 1, 1, 0, 0, 0, TimeSpan.Zero),
                NotAfter = notAfter ?? NearFuture,
                IsCertificateAuthority = isCa,
                IsSelfIssued = false,
            },
        };

    private static CryptoAsset Key(params AlgorithmUse[] uses) => new()
    {
        Id = "key-1",
        Kind = CryptoAssetKind.Key,
        Name = "my-key",
        Location = AssetLocation.Local("key-1"),
        Algorithms = uses,
    };

    private static FindingEvaluator Evaluator(ScoringWeights? weights = null) =>
        new(weights, new FakeTimeProvider(Now));

    private static Finding Single(IReadOnlyList<Finding> findings) => Assert.Single(findings);

    private static void AssertFactors(Finding finding, params (string Name, int Points)[] expected) =>
        Assert.Equal(expected, finding.Factors.Select(f => (f.Name, f.Points)).ToArray());

    // Certificate rules

    [Fact]
    public void Certificate_with_vulnerable_key_is_QDAY1001()
    {
        var asset = Certificate(Rsa, Rsa);

        var finding = Single(Evaluator().Evaluate(asset));

        Assert.Equal("QDAY1001", finding.RuleId);
        Assert.Equal("QDAY1001/cert-1", finding.Id);
        Assert.Equal("cert-1", finding.AssetId);
        Assert.Equal(QuantumSafety.Vulnerable, finding.Safety);
        Assert.Equal(ExposureType.Authentication, finding.Exposure);
        Assert.Same(asset.Algorithms[0], finding.Algorithm);
    }

    [Fact]
    public void Certificate_with_safe_key_and_vulnerable_signature_is_QDAY1002()
    {
        var asset = Certificate(Safe, Rsa);

        var finding = Single(Evaluator().Evaluate(asset));

        Assert.Equal("QDAY1002", finding.RuleId);
        Assert.Equal(AlgorithmRole.Signature, finding.Algorithm.Role);
        Assert.Same(asset.Algorithms[1], finding.Algorithm);
        Assert.Equal(QuantumSafety.Vulnerable, finding.Safety);
    }

    [Fact]
    public void Certificate_with_unknown_key_and_vulnerable_signature_is_QDAY1002()
    {
        var finding = Single(Evaluator().Evaluate(Certificate(Unknown(), Rsa)));

        Assert.Equal("QDAY1002", finding.RuleId);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Certificate_with_unrecognised_algorithm_is_QDAY1003(bool inKey)
    {
        var asset = inKey ? Certificate(Unknown(), Safe) : Certificate(Safe, Unknown());

        var finding = Single(Evaluator().Evaluate(asset));

        Assert.Equal("QDAY1003", finding.RuleId);
        Assert.Equal(QuantumSafety.Unknown, finding.Safety);
        Assert.Equal(inKey ? AlgorithmRole.PublicKey : AlgorithmRole.Signature, finding.Algorithm.Role);
        AssertFactors(finding, ("UnknownAlgorithm", 20), ("AuthenticationExposure", 10));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Certificate_with_hybrid_algorithm_is_QDAY1004(bool inKey)
    {
        var asset = inKey ? Certificate(Hybrid, Safe) : Certificate(Safe, Hybrid);

        var finding = Single(Evaluator().Evaluate(asset));

        Assert.Equal("QDAY1004", finding.RuleId);
        Assert.Equal(QuantumSafety.Transitional, finding.Safety);
        AssertFactors(finding, ("TransitionalAlgorithm", 5), ("AuthenticationExposure", 10));
    }

    [Fact]
    public void First_matching_certificate_rule_wins()
    {
        // Unknown key and hybrid signature: QDAY1003 comes before QDAY1004.
        Assert.Equal("QDAY1003", Single(Evaluator().Evaluate(Certificate(Unknown(), Hybrid))).RuleId);

        // Vulnerable signature and unknown key: QDAY1002 comes before QDAY1003.
        Assert.Equal("QDAY1002", Single(Evaluator().Evaluate(Certificate(Unknown(), Rsa))).RuleId);

        // Vulnerable key and signature: one finding only, QDAY1001.
        Assert.Equal("QDAY1001", Single(Evaluator().Evaluate(Certificate(Rsa, Rsa))).RuleId);
    }

    [Fact]
    public void Certificate_with_safe_key_and_safe_signature_has_no_finding() =>
        Assert.Empty(Evaluator().Evaluate(Certificate(Safe, Named("SLH-DSA-SHA2-128s"))));

    [Fact]
    public void Certificate_with_weakened_algorithm_gets_the_generic_finding_because_no_certificate_rule_covers_it()
    {
        // Rules 1001 to 1004 do not cover Weakened, so the generic rule for it applies.
        var finding = Single(Evaluator().Evaluate(Certificate(Named("AES-128"), Safe)));
        Assert.Equal("QDAY2002", finding.RuleId);
        Assert.Equal("QDAY2002/cert-1/PublicKey/AES-128", finding.Id);
    }

    [Fact]
    public void Certificate_with_safe_key_and_signature_and_a_vulnerable_key_exchange_gets_a_generic_finding()
    {
        var asset = Certificate(Safe, Safe) with
        {
            Algorithms = [Use(Safe, AlgorithmRole.PublicKey), Use(Safe, AlgorithmRole.Signature), Use(Rsa, AlgorithmRole.KeyExchange)],
        };

        var finding = Single(Evaluator().Evaluate(asset));

        Assert.Equal("QDAY2001", finding.RuleId);
        Assert.Equal("QDAY2001/cert-1/KeyExchange/RSA-2048", finding.Id);
        Assert.Equal(QuantumSafety.Vulnerable, finding.Safety);
    }

    [Fact]
    public void Certificate_whose_uses_are_all_safe_has_no_finding_with_a_safe_key_exchange_too()
    {
        var asset = Certificate(Safe, Safe) with
        {
            Algorithms = [Use(Safe, AlgorithmRole.PublicKey), Use(Safe, AlgorithmRole.Signature), Use(Safe, AlgorithmRole.KeyExchange)],
        };

        Assert.Empty(Evaluator().Evaluate(asset));
    }

    [Fact]
    public void Asset_without_algorithms_gets_exactly_one_unrecognised_finding_and_its_safety_is_unknown()
    {
        var asset = Key();

        var finding = Single(Evaluator().Evaluate(asset));

        Assert.Equal(QuantumSafety.Unknown, asset.Safety);
        Assert.Equal("QDAY2003", finding.RuleId);
        Assert.Equal("QDAY2003/key-1/Unknown/unknown", finding.Id);
        Assert.Equal($"No algorithm of '{asset.Name}' is known, so its quantum safety is unknown.", finding.Description);
        Assert.Equal(QuantumSafety.Unknown, finding.Safety);
        Assert.Equal(AlgorithmRole.Unknown, finding.Algorithm.Role);
        Assert.Equal("unknown", finding.Algorithm.Algorithm.Name);
        Assert.Equal(("UnknownAlgorithm", "No algorithm of the asset is known, so its quantum safety is unknown."), (finding.Factors[0].Name, finding.Factors[0].Reason));
    }

    [Fact]
    public void Certificate_without_algorithms_gets_one_unrecognised_finding()
    {
        var asset = Certificate(Safe, Safe) with { Algorithms = [] };

        Assert.Equal("QDAY2003", Single(Evaluator().Evaluate(asset)).RuleId);
    }

    [Fact]
    public void Certificate_kind_without_details_uses_the_generic_rules()
    {
        var asset = Certificate(Rsa, Rsa) with { Certificate = null };

        var findings = Evaluator().Evaluate(asset);

        Assert.Equal(["QDAY2001", "QDAY2001"], findings.Select(f => f.RuleId));
    }

    // Generic rules

    [Theory]
    [InlineData("RSA-2048", AlgorithmRole.Signature, "QDAY2001", QuantumSafety.Vulnerable)]
    [InlineData("AES-128", AlgorithmRole.Encryption, "QDAY2002", QuantumSafety.Weakened)]
    [InlineData("3DES", AlgorithmRole.Encryption, "QDAY2002", QuantumSafety.Weakened)]
    [InlineData("X25519MLKEM768", AlgorithmRole.KeyExchange, "QDAY2004", QuantumSafety.Transitional)]
    public void Generic_rule_matches_safety(string name, AlgorithmRole role, string ruleId, QuantumSafety safety)
    {
        var algorithm = name == "RSA-2048" ? Rsa : Named(name);

        var finding = Single(Evaluator().Evaluate(Key(Use(algorithm, role))));

        Assert.Equal(ruleId, finding.RuleId);
        Assert.Equal(safety, finding.Safety);
        Assert.Equal($"{ruleId}/key-1/{role}/{algorithm.Name}", finding.Id);
        Assert.Equal("key-1", finding.AssetId);
    }

    [Fact]
    public void Generic_rule_for_unknown_algorithm_is_QDAY2003()
    {
        var finding = Single(Evaluator().Evaluate(Key(Use(Unknown(), AlgorithmRole.Integrity))));

        Assert.Equal("QDAY2003", finding.RuleId);
        Assert.Equal(QuantumSafety.Unknown, finding.Safety);
        AssertFactors(finding, ("UnknownAlgorithm", 20), ("AuthenticationExposure", 10));
    }

    [Theory]
    [InlineData(AlgorithmRole.KeyExchange, ExposureType.Confidentiality)]
    [InlineData(AlgorithmRole.Encryption, ExposureType.Confidentiality)]
    [InlineData(AlgorithmRole.KeyWrap, ExposureType.Confidentiality)]
    [InlineData(AlgorithmRole.PublicKey, ExposureType.Authentication)]
    [InlineData(AlgorithmRole.Signature, ExposureType.Authentication)]
    [InlineData(AlgorithmRole.Integrity, ExposureType.Authentication)]
    [InlineData(AlgorithmRole.Unknown, ExposureType.Authentication)]
    public void Generic_exposure_follows_the_role(AlgorithmRole role, ExposureType exposure)
    {
        var finding = Single(Evaluator().Evaluate(Key(Use(Rsa, role))));

        Assert.Equal(exposure, finding.Exposure);
        var exposureFactor = exposure == ExposureType.Confidentiality
            ? ("ConfidentialityExposure", 30)
            : ("AuthenticationExposure", 10);
        AssertFactors(finding, ("VulnerableAlgorithm", 40), exposureFactor);
    }

    [Fact]
    public void Generic_safe_uses_give_nothing_and_each_unsafe_use_gives_one_finding()
    {
        var asset = Key(
            Use(Named("AES-256"), AlgorithmRole.Encryption),
            Use(Safe, AlgorithmRole.Signature),
            Use(Rsa, AlgorithmRole.KeyWrap),
            Use(Named("AES-128"), AlgorithmRole.Encryption));

        var findings = Evaluator().Evaluate(asset);

        Assert.Equal(["QDAY2001/key-1/KeyWrap/RSA-2048", "QDAY2002/key-1/Encryption/AES-128"], findings.Select(f => f.Id));
        Assert.Empty(Evaluator().Evaluate(Key(Use(Safe, AlgorithmRole.Signature))));
        Assert.Equal("QDAY2003/key-1/Unknown/unknown", Assert.Single(Evaluator().Evaluate(Key())).Id);
    }

    // Arithmetic

    [Fact]
    public void Certificate_factors_are_listed_in_contract_order()
    {
        var asset = Certificate(Rsa, Rsa, FarFuture, isCa: true);

        var finding = Single(Evaluator().Evaluate(asset));

        AssertFactors(
            finding,
            ("VulnerableAlgorithm", 40),
            ("AuthenticationExposure", 10),
            ("CertificateAuthority", 15),
            ("ValidBeyondHorizon", 15));
        Assert.Equal(80, finding.Score);
        Assert.Equal(FindingPriority.Critical, finding.Priority);
        Assert.All(finding.Factors, f => Assert.False(string.IsNullOrWhiteSpace(f.Reason)));
    }

    [Fact]
    public void Plain_certificate_scores_the_base_plus_authentication()
    {
        var finding = Single(Evaluator().Evaluate(Certificate(Rsa, Rsa, NearFuture)));

        AssertFactors(finding, ("VulnerableAlgorithm", 40), ("AuthenticationExposure", 10));
        Assert.Equal(50, finding.Score);
        Assert.Equal(FindingPriority.Medium, finding.Priority);
    }

    [Fact]
    public void Generic_key_wrap_scores_seventy()
    {
        var finding = Single(Evaluator().Evaluate(Key(Use(Rsa, AlgorithmRole.KeyWrap))));

        Assert.Equal(70, finding.Score);
        Assert.Equal(FindingPriority.High, finding.Priority);
    }

    [Fact]
    public void Horizon_boundary_is_the_end_of_the_horizon_year()
    {
        var atEnd = new DateTimeOffset(2030, 12, 31, 23, 59, 59, TimeSpan.Zero);
        var afterEnd = new DateTimeOffset(2031, 1, 1, 0, 0, 0, TimeSpan.Zero);

        var before = Single(Evaluator().Evaluate(Certificate(Rsa, Rsa, atEnd)));
        var after = Single(Evaluator().Evaluate(Certificate(Rsa, Rsa, afterEnd)));

        Assert.DoesNotContain(before.Factors, f => f.Name == "ValidBeyondHorizon");
        Assert.Contains(after.Factors, f => f.Name == "ValidBeyondHorizon");
        Assert.Equal(50, before.Score);
        Assert.Equal(65, after.Score);
    }

    [Fact]
    public void Horizon_boundary_uses_utc_for_offset_dates()
    {
        // 2031-01-01T00:30 at +01:00 is 2030-12-31T23:30 UTC, so it is not beyond the horizon.
        var notAfter = new DateTimeOffset(2031, 1, 1, 0, 30, 0, TimeSpan.FromHours(1));

        var finding = Single(Evaluator().Evaluate(Certificate(Rsa, Rsa, notAfter)));

        Assert.DoesNotContain(finding.Factors, f => f.Name == "ValidBeyondHorizon");
    }

    [Fact]
    public void Horizon_year_is_configurable()
    {
        var weights = new ScoringWeights { HorizonYear = 2027 };

        var finding = Single(Evaluator(weights).Evaluate(Certificate(Rsa, Rsa, NearFuture)));

        Assert.Contains(finding.Factors, f => f.Name == "ValidBeyondHorizon");
    }

    [Fact]
    public void Expired_certificate_gets_the_expired_factor_and_lower_score()
    {
        var notAfter = Now.AddSeconds(-1);

        var finding = Single(Evaluator().Evaluate(Certificate(Rsa, Rsa, notAfter, isCa: true)));

        AssertFactors(
            finding,
            ("VulnerableAlgorithm", 40),
            ("AuthenticationExposure", 10),
            ("CertificateAuthority", 15),
            ("Expired", -30));
        Assert.Equal(35, finding.Score);
        Assert.Equal(FindingPriority.Low, finding.Priority);
    }

    [Fact]
    public void Certificate_that_expires_exactly_now_is_not_expired()
    {
        var finding = Single(Evaluator().Evaluate(Certificate(Rsa, Rsa, Now)));

        Assert.DoesNotContain(finding.Factors, f => f.Name == "Expired");
    }

    [Fact]
    public void Score_never_goes_below_zero()
    {
        var weights = new ScoringWeights { Expired = -500 };

        var finding = Single(Evaluator(weights).Evaluate(Certificate(Rsa, Rsa, Now.AddDays(-1))));

        Assert.Equal(0, finding.Score);
        Assert.Equal(FindingPriority.Info, finding.Priority);
        Assert.Contains(finding.Factors, f => f is { Name: "Expired", Points: -500 });
    }

    [Fact]
    public void Score_is_clamped_to_one_hundred()
    {
        var weights = new ScoringWeights { VulnerableAlgorithm = 90, ConfidentialityExposure = 90 };

        var finding = Single(Evaluator(weights).Evaluate(Key(Use(Rsa, AlgorithmRole.Encryption))));

        Assert.Equal(100, finding.Score);
        Assert.Equal(FindingPriority.Critical, finding.Priority);
        Assert.Equal(180, finding.Factors.Sum(f => f.Points));
    }

    [Theory]
    [InlineData(80, FindingPriority.Critical)]
    [InlineData(79, FindingPriority.High)]
    [InlineData(60, FindingPriority.High)]
    [InlineData(59, FindingPriority.Medium)]
    [InlineData(40, FindingPriority.Medium)]
    [InlineData(39, FindingPriority.Low)]
    [InlineData(20, FindingPriority.Low)]
    [InlineData(19, FindingPriority.Info)]
    [InlineData(0, FindingPriority.Info)]
    [InlineData(100, FindingPriority.Critical)]
    public void Priority_is_the_highest_threshold_reached(int score, FindingPriority priority)
    {
        // A single generic finding scores Vulnerable + Authentication; set the base so the sum is the wanted score.
        var weights = new ScoringWeights { VulnerableAlgorithm = score - 10 };

        var finding = Single(Evaluator(weights).Evaluate(Key(Use(Rsa, AlgorithmRole.Signature))));

        Assert.Equal(Math.Clamp(score, 0, 100), finding.Score);
        Assert.Equal(priority, finding.Priority);
    }

    [Fact]
    public void Custom_weights_change_the_outcome()
    {
        var asset = Key(Use(Rsa, AlgorithmRole.KeyExchange));
        var weights = new ScoringWeights
        {
            VulnerableAlgorithm = 10,
            ConfidentialityExposure = 5,
            CriticalThreshold = 15,
        };

        var defaults = Single(Evaluator().Evaluate(asset));
        var custom = Single(Evaluator(weights).Evaluate(asset));

        Assert.Equal(70, defaults.Score);
        Assert.Equal(FindingPriority.High, defaults.Priority);
        Assert.Equal(15, custom.Score);
        Assert.Equal(FindingPriority.Critical, custom.Priority);
    }

    [Fact]
    public void Weights_default_to_the_default_weights()
    {
        var asset = Key(Use(Rsa, AlgorithmRole.KeyExchange));

        var explicitDefault = Single(new FindingEvaluator(ScoringWeights.Default).Evaluate(asset));
        var implicitDefault = Single(new FindingEvaluator().Evaluate(asset));

        Assert.Equal(explicitDefault.Score, implicitDefault.Score);
        Assert.Equal(explicitDefault.Factors, implicitDefault.Factors);
    }

    [Theory]
    [InlineData(Remediability.CustomerControlled)]
    [InlineData(Remediability.ProviderControlled)]
    [InlineData(Remediability.Unknown)]
    public void Remediability_is_copied_from_the_asset(Remediability remediability)
    {
        var certificate = Single(Evaluator().Evaluate(Certificate(Rsa, Rsa, remediability: remediability)));
        var generic = Single(Evaluator().Evaluate(Key(Use(Rsa, AlgorithmRole.KeyWrap)) with { Remediability = remediability }));

        Assert.Equal(remediability, certificate.Remediability);
        Assert.Equal(remediability, generic.Remediability);
    }

    [Fact]
    public void Evaluate_rejects_null() =>
        Assert.Throws<ArgumentNullException>(() => Evaluator().Evaluate(null!));

    // Determinism

    [Fact]
    public void Ids_titles_and_descriptions_are_fixed_sentences()
    {
        var certificate = Single(Evaluator().Evaluate(Certificate(Rsa, Rsa, FarFuture, isCa: true)));
        var generic = Single(Evaluator().Evaluate(Key(Use(Rsa, AlgorithmRole.KeyWrap))));

        Assert.Equal("Quantum-vulnerable certificate key: web-cert", certificate.Title);
        Assert.Equal(
            "The certificate 'web-cert' uses RSA-2048 as its public key, which can be broken by a large quantum computer. It is a certificate authority.",
            certificate.Description);
        Assert.Equal("Quantum-vulnerable algorithm: my-key", generic.Title);
        Assert.Equal(
            "'my-key' uses RSA-2048 for key wrapping, which can be broken by a large quantum computer.",
            generic.Description);
    }

    [Fact]
    public void A_certificate_description_says_nothing_about_when_the_certificate_expires()
    {
        const string Expected = "The certificate 'web-cert' uses RSA-2048 as its public key, which can be broken by a large quantum computer.";

        var expired = Single(Evaluator().Evaluate(Certificate(Rsa, Rsa, new DateTimeOffset(2025, 3, 4, 0, 0, 0, TimeSpan.Zero))));
        var valid = Single(Evaluator().Evaluate(Certificate(Rsa, Rsa, FarFuture)));

        Assert.Equal(Expected, expired.Description);
        Assert.Equal(Expected, valid.Description);
    }

    [Fact]
    public void Output_does_not_depend_on_the_current_culture()
    {
        var asset = Certificate(Rsa, Rsa, new DateTimeOffset(2040, 7, 9, 0, 0, 0, TimeSpan.Zero));
        var expected = Single(Evaluator().Evaluate(asset));

        var previous = CultureInfo.CurrentCulture;
        var previousUi = CultureInfo.CurrentUICulture;
        try
        {
            CultureInfo.CurrentCulture = new CultureInfo("ar-SA");
            CultureInfo.CurrentUICulture = new CultureInfo("ar-SA");
            var actual = Single(Evaluator().Evaluate(asset));

            Assert.Equal(expected.Id, actual.Id);
            Assert.Equal(expected.Title, actual.Title);
            Assert.Equal(expected.Description, actual.Description);
            Assert.Equal(expected.Factors.Select(f => f.Reason), actual.Factors.Select(f => f.Reason));
            // The date is in the reason of the factor only: the description says nothing about when the certificate expires.
            Assert.DoesNotContain("2040", actual.Description, StringComparison.Ordinal);
            Assert.Contains("2040-07-09", actual.Factors.Single(f => f.Name == "ValidBeyondHorizon").Reason, StringComparison.Ordinal);
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
            CultureInfo.CurrentUICulture = previousUi;
        }
    }

    [Fact]
    public void Evaluating_twice_gives_equal_results()
    {
        var asset = Certificate(Rsa, Rsa, FarFuture, isCa: true);

        var first = Single(Evaluator().Evaluate(asset));
        var second = Single(Evaluator().Evaluate(asset));

        Assert.Equal(first.Id, second.Id);
        Assert.Equal(first.Score, second.Score);
        Assert.Equal(first.Factors, second.Factors);
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Algorithms;
using QDay.Core.Model;
using QDay.Core.Scoring;

namespace QDay.Core.Tests;

public class ModelTests
{
    [Fact]
    public void Local_location_uses_the_local_provider()
    {
        var location = AssetLocation.Local("C:/certs/server.pem");

        Assert.Equal("local", location.ProviderId);
        Assert.Equal("local", location.ResourceType);
        Assert.Equal("C:/certs/server.pem", location.ResourceId);
        Assert.Null(location.AccountId);
        Assert.Null(location.ScopeId);
        Assert.Null(location.ParentResourceId);
        Assert.Null(location.Region);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Local_location_needs_a_description(string? description) =>
        Assert.ThrowsAny<ArgumentException>(() => AssetLocation.Local(description!));

    [Fact]
    public void Asset_collections_default_to_empty()
    {
        var asset = new CryptoAsset
        {
            Id = "a",
            Kind = CryptoAssetKind.Key,
            Name = "a",
            Location = AssetLocation.Local("a"),
            Algorithms = [],
        };

        Assert.Empty(asset.Properties);
        Assert.Null(asset.Certificate);
        Assert.Equal(Remediability.CustomerControlled, asset.Remediability);
    }

    [Fact]
    public void Certificate_collections_default_to_empty()
    {
        var details = new CertificateDetails
        {
            Subject = "CN=a",
            Issuer = "CN=a",
            SerialNumber = "01",
            Sha256Thumbprint = "AA",
            Sha1Thumbprint = "BB",
            NotBefore = DateTimeOffset.UnixEpoch,
            NotAfter = DateTimeOffset.UnixEpoch,
            IsCertificateAuthority = false,
            IsSelfIssued = true,
        };

        Assert.Empty(details.SubjectAlternativeNames);
        Assert.Empty(details.KeyUsages);
        Assert.Empty(details.ExtendedKeyUsages);
        Assert.Null(details.PathLengthConstraint);
    }

    [Fact]
    public void Scoring_weights_have_the_documented_defaults()
    {
        var weights = ScoringWeights.Default;

        Assert.Equal(40, weights.VulnerableAlgorithm);
        Assert.Equal(20, weights.UnknownAlgorithm);
        Assert.Equal(10, weights.WeakenedAlgorithm);
        Assert.Equal(5, weights.TransitionalAlgorithm);
        Assert.Equal(30, weights.ConfidentialityExposure);
        Assert.Equal(10, weights.AuthenticationExposure);
        Assert.Equal(15, weights.CertificateAuthority);
        Assert.Equal(15, weights.ValidBeyondHorizon);
        Assert.Equal(-30, weights.Expired);
        Assert.Equal(2030, weights.HorizonYear);
        Assert.Equal(80, weights.CriticalThreshold);
        Assert.Equal(60, weights.HighThreshold);
        Assert.Equal(40, weights.MediumThreshold);
        Assert.Equal(20, weights.LowThreshold);
    }

    [Fact]
    public void Priority_numbering_is_pinned()
    {
        Assert.Equal(0, (int)FindingPriority.Info);
        Assert.Equal(1, (int)FindingPriority.Low);
        Assert.Equal(2, (int)FindingPriority.Medium);
        Assert.Equal(3, (int)FindingPriority.High);
        Assert.Equal(4, (int)FindingPriority.Critical);
    }

    [Fact]
    public void Quantum_safety_numbering_is_pinned()
    {
        Assert.Equal(0, (int)QuantumSafety.Unknown);
        Assert.Equal(1, (int)QuantumSafety.Vulnerable);
        Assert.Equal(2, (int)QuantumSafety.Weakened);
        Assert.Equal(3, (int)QuantumSafety.Transitional);
        Assert.Equal(4, (int)QuantumSafety.Safe);
    }

    [Theory]
    [InlineData(FindingPriority.Info, true)]
    [InlineData(FindingPriority.Low, true)]
    [InlineData(FindingPriority.Medium, true)]
    [InlineData(FindingPriority.High, false)]
    [InlineData(FindingPriority.Critical, false)]
    public void HasFindingsAtOrAbove_compares_with_the_highest_finding(FindingPriority threshold, bool expected)
    {
        var result = ResultWith(FindingPriority.Low, FindingPriority.Medium);

        Assert.Equal(expected, result.HasFindingsAtOrAbove(threshold));
    }

    [Fact]
    public void HasFindingsAtOrAbove_is_false_without_findings() =>
        Assert.False(ResultWith().HasFindingsAtOrAbove(FindingPriority.Info));

    private static ScanResult ResultWith(params FindingPriority[] priorities) => new()
    {
        Status = ScanStatus.Complete,
        StartedAt = DateTimeOffset.UnixEpoch,
        CompletedAt = DateTimeOffset.UnixEpoch,
        Assets = [],
        Findings =
        [
            .. priorities.Select(p => new Finding
            {
                Id = "R/" + p,
                RuleId = "R",
                Title = "t",
                Description = "d",
                AssetId = "a",
                Algorithm = new AlgorithmUse { Algorithm = AlgorithmCatalog.Rsa(2048), Role = AlgorithmRole.PublicKey },
                Safety = QuantumSafety.Vulnerable,
                Exposure = ExposureType.Authentication,
                Remediability = Remediability.CustomerControlled,
                Score = 50,
                Priority = p,
                Factors = [],
            }),
        ],
        Skipped = [],
        Scopes = [],
        UnresolvedTargets = [],
        Weights = ScoringWeights.Default,
    };
}

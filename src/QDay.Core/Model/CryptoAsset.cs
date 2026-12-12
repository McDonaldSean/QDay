// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Collections.ObjectModel;

using QDay.Core.Algorithms;
using QDay.Core.Milestones;

namespace QDay.Core.Model;

/// <summary>Something that uses cryptography: a certificate, a key or a protocol configuration.</summary>
public sealed record CryptoAsset
{
    /// <summary>Gets the ID, stable and unique within a scan.</summary>
    public required string Id { get; init; }

    /// <summary>Gets the kind of asset.</summary>
    public required CryptoAssetKind Kind { get; init; }

    /// <summary>Gets the display name.</summary>
    public required string Name { get; init; }

    /// <summary>Gets where the asset lives.</summary>
    public required AssetLocation Location { get; init; }

    /// <summary>Gets the algorithms the asset uses, with their roles.</summary>
    public required IReadOnlyList<AlgorithmUse> Algorithms { get; init; }

    /// <summary>Gets the certificate details, for a certificate.</summary>
    public CertificateDetails? Certificate { get; init; }

    /// <summary>Gets who can change the asset.</summary>
    public Remediability Remediability { get; init; } = Remediability.CustomerControlled;

    /// <summary>Gets provider-specific properties; empty by default.</summary>
    public IReadOnlyDictionary<string, string> Properties { get; init; } = ReadOnlyDictionary<string, string>.Empty;

    /// <summary>
    /// Gets the answer to "is this asset safe against a quantum computer?": the worst <see cref="CryptoAlgorithm.Safety"/> among all of its <see cref="Algorithms"/>,
    /// whatever role each one has. From worst to best the order is <see cref="QuantumSafety.Vulnerable"/>, <see cref="QuantumSafety.Unknown"/>,
    /// <see cref="QuantumSafety.Weakened"/>, <see cref="QuantumSafety.Transitional"/> and <see cref="QuantumSafety.Safe"/>. An algorithm that QDay does not recognise ranks
    /// directly under <see cref="QuantumSafety.Vulnerable"/>, because it may be vulnerable. A value that is not a member of <see cref="QuantumSafety"/> counts as
    /// <see cref="QuantumSafety.Unknown"/>. An asset without algorithms is <see cref="QuantumSafety.Unknown"/>: nothing is known about it, so it is not called safe.
    /// </summary>
    /// <remarks>
    /// The value is computed from <see cref="Algorithms"/> every time it is read; it is not stored and plays no part in equality.
    /// It says whether the asset is safe. It does not say how urgent a migration is: that is the score and the priority of a <see cref="Finding"/>.
    /// For a certificate this covers its own public key and the signature on it, not the certificates of its issuers.
    /// A hybrid stays <see cref="QuantumSafety.Transitional"/>, so that a caller can accept it on purpose.
    /// </remarks>
    public QuantumSafety Safety
    {
        get
        {
            QuantumSafety? worst = null;
            foreach (var use in Algorithms)
            {
                var safety = use.Algorithm.Safety;
                if (!Enum.IsDefined(safety))
                {
                    safety = QuantumSafety.Unknown;
                }

                if (worst is null || Rank(safety) < Rank(worst.Value))
                {
                    worst = safety;
                }
            }

            return worst ?? QuantumSafety.Unknown;
        }
    }

    /// <summary>
    /// Gets a value indicating whether <see cref="Safety"/> is <see cref="QuantumSafety.Safe"/>: every algorithm of the asset is post-quantum, or symmetric with enough margin.
    /// It is <see langword="false"/> for a hybrid (<see cref="QuantumSafety.Transitional"/>), for an asset without algorithms and for an algorithm that is not recognised.
    /// </summary>
    /// <remarks>
    /// It answers whether the asset is safe, not which asset to migrate first: that is the score and the priority of a <see cref="Finding"/>.
    /// For a certificate this covers its own public key and the signature on it, not the certificates of its issuers.
    /// A caller that accepts a hybrid can test <c>asset.Safety is QuantumSafety.Safe or QuantumSafety.Transitional</c> instead.
    /// </remarks>
    public bool IsQuantumSafe => Safety == QuantumSafety.Safe;

    /// <summary>
    /// Gets the dated milestones that apply to the asset, earliest first: see <see cref="MilestoneCatalog.For"/> for the rules. It is empty when none applies.
    /// </summary>
    /// <remarks>
    /// The value is computed from <see cref="Algorithms"/> every time it is read; it is not stored and plays no part in equality. A milestone never changes
    /// <see cref="Safety"/>, the findings, the score or the priority.
    /// </remarks>
    public IReadOnlyList<Milestone> Milestones => MilestoneCatalog.For(this);

    /// <summary>
    /// Gets the earliest of the <see cref="Milestones"/>, or <see langword="null"/> when none applies. When two share a date, the one that comes first in <see cref="MilestoneCatalog.All"/>.
    /// It does not depend on today's date: a milestone whose date has passed can still be the earliest.
    /// </summary>
    public Milestone? EarliestMilestone => Milestones is [var first, ..] ? first : null;

    // Worst first. The numeric values of the enum are not in this order (Unknown is 0), so they cannot be compared.
    private static int Rank(QuantumSafety safety) => safety switch
    {
        QuantumSafety.Vulnerable => 0,
        QuantumSafety.Unknown => 1,
        QuantumSafety.Weakened => 2,
        QuantumSafety.Transitional => 3,
        _ => 4,
    };
}

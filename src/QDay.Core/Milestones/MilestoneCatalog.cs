// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using QDay.Core.Algorithms;
using QDay.Core.Model;

namespace QDay.Core.Milestones;

/// <summary>
/// The dated milestones that QDay knows, and the rules that say which of them apply to an asset. Everything that a date or a source can change is in this one file.
/// </summary>
/// <remarks>
/// <para>
/// The catalog holds only milestones that a primary source publishes, and only those: no other profile (for example CNSA 2.0), no TLS date and no draft is in it.
/// A milestone does not change <see cref="CryptoAsset.Safety"/>, the findings, the score or the priority of anything.
/// </para>
/// <para>
/// Sources, as of <see cref="AsOf"/>:
/// NIST IR 8547, "Transition to Post-Quantum Cryptography Standards" (https://csrc.nist.gov/pubs/ir/8547/final): the quantum-vulnerable public-key algorithms
/// (RSA signatures and key establishment, ECDSA, EdDSA, finite-field DH and MQV, ECDH and MQV) are deprecated after 2030 and disallowed after 2035 under NIST standards, at every key size;
/// SHA-1 and the 112-bit hashes SHA-224, SHA-512/224 and SHA3-224 are disallowed after 2030 in FIPS-validated cryptographic modules.
/// Executive Order 14412 (2026-06-22, Federal Register document 2026-12909) and OMB memorandum M-26-15 (2026-06-24): US federal high value assets and high-impact systems
/// use post-quantum key establishment by 2030-12-31 and post-quantum digital signatures by 2031-12-31.
/// </para>
/// </remarks>
public static class MilestoneCatalog
{
    private static readonly MilestoneSource NistIr8547 = new()
    {
        Name = "NIST IR 8547 (October 2026)",
        Url = "https://csrc.nist.gov/pubs/ir/8547/final",
    };

    private static readonly MilestoneSource ExecutiveOrder14412 = new()
    {
        Name = "Executive Order 14412 (2026-06-22)",
        Url = "https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks",
    };

    private static readonly MilestoneSource OmbM2615 = new()
    {
        Name = "OMB M-26-15 (2026-06-24)",
        Url = "https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf",
    };

    private const string NistScope = "Systems that follow NIST standards (US federal systems and FIPS-validated modules)";
    private const string FederalScope = "US federal high value assets and high-impact systems";

    private static readonly Milestone ShortHashes = new()
    {
        Id = "NIST-IR-8547-HASH-2030",
        Title = "SHA-1 and 224-bit hashes disallowed after 2030",
        Scope = NistScope,
        Kind = MilestoneKind.Disallowed,
        Date = new DateOnly(2030, 12, 31),
        Sources = [NistIr8547],
    };

    private static readonly Milestone Deprecated = new()
    {
        Id = "NIST-IR-8547-DEPRECATED-2030",
        Title = "Quantum-vulnerable public-key algorithms deprecated after 2030",
        Scope = NistScope,
        Kind = MilestoneKind.Deprecated,
        Date = new DateOnly(2030, 12, 31),
        Sources = [NistIr8547],
    };

    private static readonly Milestone KeyEstablishment = new()
    {
        Id = "EO-14412-KEY-ESTABLISHMENT-2030",
        Title = "Post-quantum key establishment by 2030-12-31",
        Scope = FederalScope,
        Kind = MilestoneKind.MigrateBy,
        Date = new DateOnly(2030, 12, 31),
        Sources = [ExecutiveOrder14412, OmbM2615],
    };

    private static readonly Milestone Signatures = new()
    {
        Id = "EO-14412-SIGNATURES-2031",
        Title = "Post-quantum digital signatures by 2031-12-31",
        Scope = FederalScope,
        Kind = MilestoneKind.MigrateBy,
        Date = new DateOnly(2031, 12, 31),
        Sources = [ExecutiveOrder14412, OmbM2615],
    };

    private static readonly Milestone Disallowed = new()
    {
        Id = "NIST-IR-8547-DISALLOWED-2035",
        Title = "Quantum-vulnerable public-key algorithms disallowed after 2035",
        Scope = NistScope,
        Kind = MilestoneKind.Disallowed,
        Date = new DateOnly(2035, 12, 31),
        Sources = [NistIr8547],
    };

    // The hash names after the normalisation of IsShortHash: upper case, without "-", "_" or spaces.
    private static readonly HashSet<string> ShortHashNames = new(StringComparer.Ordinal)
    {
        "SHA1",
        "SHA224",
        "SHA512/224",
        "SHA512224",
        "SHA512T224",
        "SHA3224",
    };

    /// <summary>Gets the date the catalog was last checked against its sources.</summary>
    public static DateOnly AsOf { get; } = new(2026, 12, 12);

    /// <summary>
    /// Gets every milestone, by date, and for the same date in a fixed order: the milestones for all systems before those for US federal systems.
    /// The order of an asset's <see cref="CryptoAsset.Milestones"/> follows it.
    /// </summary>
    public static IReadOnlyList<Milestone> All { get; } = [ShortHashes, Deprecated, KeyEstablishment, Signatures, Disallowed];

    /// <summary>Gets the documents the milestones come from, without duplicates, in the order of <see cref="All"/>.</summary>
    public static IReadOnlyList<MilestoneSource> Sources { get; } = [NistIr8547, ExecutiveOrder14412, OmbM2615];

    /// <summary>
    /// Finds the milestones that apply to an asset, earliest first (see <see cref="All"/> for ties).
    /// </summary>
    /// <remarks>
    /// <para>The rules:</para>
    /// <list type="bullet">
    /// <item><description>An algorithm use whose <see cref="CryptoAlgorithm.Safety"/> is <see cref="QuantumSafety.Vulnerable"/> brings the two milestones of NIST IR 8547 for such algorithms (deprecated after 2030, disallowed after 2035). It counts whatever the use is: the public key of a certificate and its signature alike. DSA is the exception: IR 8547 does not list it (FIPS 186-5 already retired it for signing), so it brings the federal milestones only. X25519 and X448 are ECDH and keep the NIST milestones.</description></item>
    /// <item><description>The same use brings the milestones of the executive order. Diffie-Hellman, X25519 and X448 are key establishment whatever their role. For every other algorithm the role decides: <see cref="AlgorithmRole.KeyExchange"/>, <see cref="AlgorithmRole.Encryption"/> and <see cref="AlgorithmRole.KeyWrap"/> are key establishment; <see cref="AlgorithmRole.Unknown"/> is both, because either may apply and fewer would understate; every other role, including <see cref="AlgorithmRole.PublicKey"/> (so a certificate) and <see cref="AlgorithmRole.Integrity"/>, is a signature. This is the split of <see cref="ExposureType.Confidentiality"/> and <see cref="ExposureType.Authentication"/> that the score uses, except for the unknown role.</description></item>
    /// <item><description>A <see cref="AlgorithmRole.Signature"/> use whose hash is SHA-1, SHA-224, SHA-512/224 or SHA3-224 brings the hash milestone, whatever the signature algorithm is.</description></item>
    /// <item><description>An algorithm that QDay does not recognise brings no milestone of the first two kinds: it may be a symmetric key, and a date that is not known to apply must not be stated. Such an asset is still not quantum-safe, and the reports count it separately.</description></item>
    /// <item><description>A quantum-safe asset, a hybrid and a weakened symmetric algorithm bring none of them either.</description></item>
    /// </list>
    /// <para>An asset has one use for each algorithm in <see cref="CryptoAsset.Algorithms"/>. A Key Vault key has one, the most exposed one: a key that may both wrap and sign is a key-wrap use, so it gets the key-establishment milestone only, which is the earlier date.</para>
    /// </remarks>
    /// <param name="asset">The asset.</param>
    /// <returns>The milestones, each at most once; empty when none applies.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="asset"/> is null.</exception>
    public static IReadOnlyList<Milestone> For(CryptoAsset asset)
    {
        ArgumentNullException.ThrowIfNull(asset);

        bool shortHash = false, nist = false, keyEstablishment = false, signature = false;
        foreach (var use in asset.Algorithms)
        {
            if (use.Role == AlgorithmRole.Signature && IsShortHash(use.Algorithm.HashAlgorithm))
            {
                shortHash = true;
            }

            if (use.Algorithm.Safety != QuantumSafety.Vulnerable)
            {
                continue;
            }

            // IR 8547 lists RSA, ECDSA, EdDSA, DH and MQV, ECDH and MQV. DSA is not in its tables (FIPS 186-5 already retired it for signing), so it brings the federal milestones only.
            if (use.Algorithm.Family != AlgorithmFamily.Dsa)
            {
                nist = true;
            }

            // Diffie-Hellman and X25519 and X448 only establish keys, whatever role the asset gives them. For the others the role decides, and a role that is not known
            // gets both federal milestones, because either may apply.
            if (use.Algorithm.Family is AlgorithmFamily.DiffieHellman or AlgorithmFamily.MontgomeryDh
                || use.Role is AlgorithmRole.KeyExchange or AlgorithmRole.Encryption or AlgorithmRole.KeyWrap)
            {
                keyEstablishment = true;
            }
            else if (use.Role == AlgorithmRole.Unknown)
            {
                keyEstablishment = true;
                signature = true;
            }
            else
            {
                signature = true;
            }
        }

        var found = new List<Milestone>(5);
        foreach (var milestone in All)
        {
            if (ReferenceEquals(milestone, ShortHashes) ? shortHash
                : ReferenceEquals(milestone, KeyEstablishment) ? keyEstablishment
                : ReferenceEquals(milestone, Signatures) ? signature
                : nist)
            {
                found.Add(milestone);
            }
        }

        return found;
    }

    /// <summary>Counts, for every milestone of the catalog, the assets that it applies to.</summary>
    /// <param name="assets">The assets.</param>
    /// <returns>One entry for each milestone of <see cref="All"/>, in that order, also when the count is 0.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="assets"/> is null.</exception>
    public static IReadOnlyList<MilestoneTally> Tally(IEnumerable<CryptoAsset> assets)
    {
        ArgumentNullException.ThrowIfNull(assets);

        var counts = new int[All.Count];
        foreach (var asset in assets)
        {
            foreach (var milestone in For(asset))
            {
                counts[IndexOf(milestone)]++;
            }
        }

        var tally = new MilestoneTally[All.Count];
        for (var i = 0; i < tally.Length; i++)
        {
            tally[i] = new MilestoneTally { Milestone = All[i], Assets = counts[i] };
        }

        return tally;
    }

    /// <summary>Counts the assets that are not quantum-safe and that no milestone applies to: an algorithm that QDay does not recognise, a weakened one or a hybrid.</summary>
    /// <param name="assets">The assets.</param>
    /// <returns>The number of such assets.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="assets"/> is null.</exception>
    public static int CountNotSafeWithoutMilestone(IEnumerable<CryptoAsset> assets)
    {
        ArgumentNullException.ThrowIfNull(assets);

        var count = 0;
        foreach (var asset in assets)
        {
            if (!asset.IsQuantumSafe && For(asset).Count == 0)
            {
                count++;
            }
        }

        return count;
    }

    private static int IndexOf(Milestone milestone)
    {
        for (var i = 0; i < All.Count; i++)
        {
            if (ReferenceEquals(All[i], milestone))
            {
                return i;
            }
        }

        throw new InvalidOperationException("A milestone is not in the catalog.");
    }

    private static bool IsShortHash(string? hash)
    {
        if (string.IsNullOrWhiteSpace(hash))
        {
            return false;
        }

        var normalised = hash.Replace("-", string.Empty, StringComparison.Ordinal).Replace("_", string.Empty, StringComparison.Ordinal)
            .Replace(" ", string.Empty, StringComparison.Ordinal).ToUpperInvariant();
        return ShortHashNames.Contains(normalised);
    }
}

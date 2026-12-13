// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Globalization;

using QDay.Azure.Internal.Tls;
using QDay.Core.Algorithms;
using QDay.Core.Model;

namespace QDay.Azure.Internal;

/// <summary>
/// Turns the two probes of one host into a <see cref="CryptoAsset"/> of kind <see cref="CryptoAssetKind.Protocol"/>, or into the reason that nothing can be said about it.
/// <para>
/// The asset has one algorithm use, with the role <see cref="AlgorithmRole.KeyExchange"/>: how the server establishes the keys of a connection. It comes from the probe that offered the hybrid
/// groups first and then the classical ones, because that is what a current client offers and so what its traffic gets. When that probe says nothing about the key exchange, the probe that offered
/// only the hybrid groups is used instead. A group is classified by <see cref="AlgorithmCatalog"/>: the hybrid groups are <see cref="QuantumSafety.Transitional"/>, x25519, x448 and the
/// secp groups are <see cref="QuantumSafety.Vulnerable"/>. A TLS 1.2 ServerHello says only how its cipher suite establishes keys, so it is ECDHE or DHE (both Vulnerable) or RSA (Vulnerable,
/// and without forward secrecy); the group of an ECDHE suite is in a later message that a probe never reads.
/// </para>
/// </summary>
internal static class TlsKeyExchangeAssets
{
    /// <summary>The resource type of the asset: the TLS endpoint of a host.</summary>
    public const string ResourceType = "tls/endpoint";

    /// <summary>What the probes of one host came to.</summary>
    /// <param name="Asset">The asset, or <see langword="null"/> when nothing can be said about the key exchange of the host.</param>
    /// <param name="ErrorCode">When there is no asset, the short code of the reason.</param>
    /// <param name="Reason">When there is no asset, why the host was skipped.</param>
    public sealed record Outcome(CryptoAsset? Asset, string? ErrorCode, SkipReason Reason);

    /// <summary>Builds the asset of a host, or says why there is none.</summary>
    /// <param name="providerId">The provider ID of the asset's location.</param>
    /// <param name="source">The resource that serves the host.</param>
    /// <param name="host">The host name.</param>
    /// <param name="scopeId">The ID of the scope.</param>
    /// <param name="scopeAccountId">The tenant of the scope, used when the resource has none.</param>
    /// <param name="postQuantumOnly">What the probe that offered only the hybrid groups found.</param>
    /// <param name="postQuantumFirst">What the probe that offered the hybrid groups first and then the classical ones found; <see langword="null"/> when it was not made.</param>
    /// <returns>The asset, or the reason there is none.</returns>
    public static Outcome Create(string providerId, TlsHostRecord source, string host, string scopeId, string? scopeAccountId, TlsProbeResult postQuantumOnly, TlsProbeResult? postQuantumFirst)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(postQuantumOnly);

        var primary = postQuantumFirst is { HasKeyExchange: true } ? postQuantumFirst : postQuantumOnly.HasKeyExchange ? postQuantumOnly : null;
        if (primary is null)
        {
            var (reason, code) = Skip(postQuantumFirst ?? postQuantumOnly);
            return new Outcome(null, code, reason);
        }

        var location = new AssetLocation
        {
            ProviderId = providerId,
            ResourceId = "tls://" + host + ":" + TlsConnector.Port.ToString(CultureInfo.InvariantCulture),
            ResourceType = ResourceType,
            AccountId = source.TenantId ?? scopeAccountId,
            ScopeId = scopeId,
            ParentResourceId = source.Id,
            Region = source.Location,
        };

        var properties = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["azure.tls.host"] = host,
            ["azure.tls.sourceResourceId"] = source.Id,
            ["azure.tls.version"] = primary.VersionName ?? "unknown",
            ["azure.tls.keyExchange"] = KeyExchangeName(primary),
            ["azure.tls.resultPqOnlyOffer"] = postQuantumOnly.Word,
            ["azure.tls.pqGroupSupported"] = PostQuantumSupported(postQuantumOnly, postQuantumFirst),
        };

        if (GroupName(postQuantumOnly) is { } onlyGroup)
        {
            properties["azure.tls.groupPqOnlyOffer"] = onlyGroup;
        }

        if (postQuantumFirst is not null)
        {
            properties["azure.tls.resultFullOffer"] = postQuantumFirst.Word;
            if (GroupName(postQuantumFirst) is { } fullGroup)
            {
                properties["azure.tls.groupFullOffer"] = fullGroup;
            }
        }

        return new Outcome(
            new CryptoAsset
            {
                Id = location.ResourceId,
                Kind = CryptoAssetKind.Protocol,
                Name = host,
                Location = location,
                Algorithms = [new AlgorithmUse { Algorithm = AlgorithmOf(primary), Role = AlgorithmRole.KeyExchange }],

                // The key exchange of a host that Azure serves is chosen by the platform. A customer can add a front end that changes it, but not the setting of the site.
                Remediability = Remediability.ProviderControlled,
                Properties = properties,
            },
            null,
            SkipReason.Unknown);
    }

    // The group of the probe, when it names one.
    private static string? GroupName(TlsProbeResult result) => result.Group is { } group ? TlsGroups.NameOf(group) : null;

    private static string KeyExchangeName(TlsProbeResult result) => GroupName(result) ?? result.KeyExchange switch
    {
        TlsKeyExchange.Ecdhe => "ECDHE",
        TlsKeyExchange.Dhe => "DHE",
        _ => "RSA",
    };

    // "yes" when a server selected a hybrid group in either probe. "no" only when the probe that offered nothing but hybrid groups drew an alert that says the server has no group in common
    // (handshake_failure 40, illegal_parameter 47, insufficient_security 71), or a classical group (it was not offered, so this should not happen). A closed connection, a timeout, a TLS 1.2 hello, an alert
    // of another kind and a reply that is not TLS say nothing about the groups, so they are "unknown".
    private static string PostQuantumSupported(TlsProbeResult onlyHybrid, TlsProbeResult? full)
    {
        if ((onlyHybrid.Group is { } onlyGroup && TlsGroups.IsHybrid(onlyGroup)) || (full?.Group is { } fullGroup && TlsGroups.IsHybrid(fullGroup)))
        {
            return "yes";
        }

        return onlyHybrid is { Kind: TlsProbeKind.Alert, AlertDescription: 40 or 47 or 71 } || onlyHybrid.Group is not null ? "no" : "unknown";
    }

    private static CryptoAlgorithm AlgorithmOf(TlsProbeResult result)
    {
        var name = KeyExchangeName(result);
        return result.Group switch
        {
            TlsGroups.Secp256r1 => AlgorithmCatalog.EllipticCurve("P-256"),
            TlsGroups.Secp384r1 => AlgorithmCatalog.EllipticCurve("P-384"),
            TlsGroups.Secp521r1 => AlgorithmCatalog.EllipticCurve("P-521"),
            TlsGroups.X25519 => Lookup("X25519"),
            TlsGroups.X448 => Lookup("X448"),
            _ => Lookup(name),
        };
    }

    // The names of the hybrid groups, X25519, X448 and the family names ECDHE, DHE and RSA are all in the catalog. A name that is not is not called safe.
    private static CryptoAlgorithm Lookup(string name) => AlgorithmCatalog.TryGetByName(name, out var algorithm) ? algorithm : AlgorithmCatalog.Unknown(name);

    private static (SkipReason Reason, string Code) Skip(TlsProbeResult result) => result.Kind switch
    {
        TlsProbeKind.NameNotResolved => (SkipReason.Unreachable, "TlsNameNotResolved"),
        TlsProbeKind.Refused => (SkipReason.Unreachable, "TlsConnectionRefused"),
        TlsProbeKind.Timeout => (SkipReason.Unreachable, "TlsTimeout"),
        TlsProbeKind.Unreachable => (SkipReason.Unreachable, "TlsUnreachable"),
        TlsProbeKind.AddressNotAllowed => (SkipReason.Unsupported, "TlsAddressNotAllowed"),
        TlsProbeKind.Alert => (SkipReason.Unsupported, "TlsAlert" + (result.AlertDescription ?? 0).ToString(CultureInfo.InvariantCulture)),
        TlsProbeKind.Closed => (SkipReason.Unsupported, "TlsConnectionClosed"),
        TlsProbeKind.Malformed => (SkipReason.Unsupported, "TlsUnreadableReply"),
        _ => (SkipReason.Unsupported, "TlsNoGroup"),
    };
}

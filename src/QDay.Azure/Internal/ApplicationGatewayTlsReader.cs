// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Diagnostics.CodeAnalysis;
using System.Globalization;

using Microsoft.Extensions.Logging;

using QDay.Core.Algorithms;
using QDay.Core.Model;

namespace QDay.Azure.Internal;

/// <summary>The TLS policy that applies to one HTTPS listener, as far as the documentation of Application Gateway says what it allows.</summary>
/// <param name="Source">Where the policy comes from: <c>profile</c> (the SSL profile of the listener), <c>gateway</c> (the <c>sslPolicy</c> of the gateway) or <c>default</c> (the policy the gateway reports as its default).</param>
/// <param name="Type"><c>Predefined</c>, <c>Custom</c> or <c>CustomV2</c>.</param>
/// <param name="Name">The name of the predefined policy, or <see langword="null"/> for a custom one.</param>
/// <param name="MinVersion">The lowest TLS version the policy allows, <c>1.0</c> to <c>1.3</c>.</param>
/// <param name="Tls13">Whether TLS 1.3 can be negotiated.</param>
/// <param name="KeyExchanges">The key exchanges the policy allows on this gateway, from <c>ECDHE</c>, <c>DHE</c> and <c>RSA</c> (RSA key transport), in that order. A gateway of a v2 tier never uses DHE, so it is left out there. The documentation names no post-quantum or hybrid group for any policy, so none of them is a post-quantum one.</param>
internal sealed record ApplicationGatewayTlsPolicy(string Source, string Type, string? Name, string MinVersion, bool Tls13, IReadOnlyList<string> KeyExchanges);

/// <summary>
/// Turns the HTTPS listeners of one Application Gateway into assets: one protocol asset for each, with one key exchange use, the weakest the TLS policy allows (RSA key transport, which has no forward secrecy, then DHE, then ECDHE), and all the allowed ones in a property. Nothing is sent to the gateway: what Resource Graph returned is all there is. The policy of a listener is
/// found in this order: the <c>sslPolicy</c> of the SSL profile the listener names, when the profile has one; the <c>sslPolicy</c> of the gateway; the <c>defaultPredefinedSslPolicy</c> that the gateway reports. A listener whose policy cannot be told
/// is skipped with <see cref="SkipReason.Unsupported"/> and a code: <c>InvalidListenerName</c>, <c>DuplicateListenerName</c>, <c>InvalidSslProfileReference</c>, <c>UnknownSslProfile</c>, <c>DefaultPolicyNotReported</c>, <c>UnsupportedPolicy</c> (a legacy
/// <c>disabledSslProtocols</c> setting without a policy type), <c>UnreadablePolicy</c>, <c>UnknownPolicyType</c>, <c>UnknownPredefinedPolicy</c> or <c>UnknownCipherSuite</c>. Nothing is guessed. Listeners are reported in the order of their names (ordinal);
/// the asset ID is the ID of the gateway, <c>/httpListeners/</c> and the name.
/// </summary>
internal static class ApplicationGatewayTlsReader
{
    /// <summary>The resource type of a listener, which is the type of its assets.</summary>
    public const string ListenerResourceType = "Microsoft.Network/applicationGateways/httpListeners";

    /// <summary>The page of the documentation that the policies below come from.</summary>
    public const string PolicyDocumentation = "https://learn.microsoft.com/en-us/azure/application-gateway/application-gateway-ssl-policy-overview";

    /// <summary>The day the policies below were last checked against <see cref="PolicyDocumentation"/>.</summary>
    public const string PolicyDocumentationDate = "2026-12-12";

    /// <summary>The property that says Application Gateway documents no post-quantum key exchange, and as of when.</summary>
    public const string PostQuantumProperty = "azure.applicationGateway.tls.postQuantumKeyExchange";

    private const string ProviderId = "azure";
    private const string InvalidNameForLog = "(invalid)";
    private const string Prefix = "azure.applicationGateway.";

    // The tiers of the v2 architecture, which never use DHE cipher suites (the "DHE Ciphers" row of the v1 and v2 comparison, and the limitations of the TLS policy page). The Basic tier is a v2 tier. Only Standard and WAF are v1.
    private static readonly string[] V2Tiers = ["Standard_v2", "WAF_v2", "Basic", "Basic_v2", "Basic_WAF_v2"];

    // From the table of predefined policies on the page above: the lowest protocol version, whether TLS 1.3 is enabled, and the key exchange of the cipher suites each policy allows.
    private static readonly Dictionary<string, (string MinVersion, bool Tls13, string[] KeyExchanges)> Predefined = new(StringComparer.Ordinal)
    {
        ["AppGwSslPolicy20150501"] = ("1.0", false, ["ECDHE", "DHE", "RSA"]),
        ["AppGwSslPolicy20170401"] = ("1.1", false, ["ECDHE", "RSA"]),
        ["AppGwSslPolicy20170401S"] = ("1.2", false, ["ECDHE", "RSA"]),
        ["AppGwSslPolicy20220101"] = ("1.2", true, ["ECDHE"]),
        ["AppGwSslPolicy20220101S"] = ("1.2", true, ["ECDHE"]),
    };

    /// <summary>Reads the HTTPS listeners of one gateway.</summary>
    /// <param name="gateway">The gateway.</param>
    /// <param name="providerName">The name of the provider, for the skipped entries.</param>
    /// <param name="scopeId">The ID of the scope the gateway was found under, which goes on every asset.</param>
    /// <param name="scopeAccountId">The tenant of the scope, used when the gateway's row has none.</param>
    /// <param name="logger">Receives a debug line for each skipped listener.</param>
    /// <returns>The assets and the skipped listeners.</returns>
    public static ApplicationGatewayReadResult Read(ApplicationGatewayRecord gateway, string providerName, string scopeId, string? scopeAccountId, ILogger logger)
    {
        ArgumentNullException.ThrowIfNull(gateway);
        ArgumentNullException.ThrowIfNull(providerName);
        ArgumentNullException.ThrowIfNull(scopeId);
        ArgumentNullException.ThrowIfNull(logger);

        var assets = new List<CryptoAsset>();
        var skipped = new List<SkippedResource>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // Only HTTPS listeners have a TLS policy. Valid names first, in order; an entry without a valid name comes last, so that the order does not depend on the service.
        var listeners = gateway.HttpListeners
            .Where(listener => string.Equals(listener.Protocol, "Https", StringComparison.OrdinalIgnoreCase))
            .OrderBy(listener => listener.Name is null)
            .ThenBy(listener => listener.Name, StringComparer.Ordinal)
            .ThenBy(listener => listener.Index);

        foreach (var listener in listeners)
        {
            if (listener.Name is not { } name)
            {
                Skip(InvalidNameForLog, gateway.Id + "/httpListeners[" + listener.Index.ToString(CultureInfo.InvariantCulture) + "]", "InvalidListenerName");
                continue;
            }

            var resourceId = gateway.Id + "/httpListeners/" + name;
            if (!seen.Add(name))
            {
                Skip(name, resourceId, "DuplicateListenerName");
                continue;
            }

            if (!TryResolve(gateway, listener, out var policy, out var code))
            {
                Skip(name, resourceId, code);
                continue;
            }

            // A gateway of a v2 tier does not use the DHE cipher suites, whatever the policy lists. When nothing else is left the listener cannot be judged.
            if (policy.KeyExchanges.Contains("DHE") && IsV2(gateway.SkuTier))
            {
                string[] withoutDhe = [.. policy.KeyExchanges.Where(keyExchange => keyExchange != "DHE")];
                if (withoutDhe.Length == 0)
                {
                    Skip(name, resourceId, "UnreadablePolicy");
                    continue;
                }

                policy = policy with { KeyExchanges = withoutDhe };
            }

            assets.Add(CreateAsset(gateway, listener, name, resourceId, policy, scopeId, scopeAccountId));
        }

        return new ApplicationGatewayReadResult { Assets = assets, Skipped = skipped };

        void Skip(string name, string resourceId, string code)
        {
            skipped.Add(new SkippedResource
            {
                ProviderName = providerName,
                ResourceId = resourceId,
                ResourceType = ListenerResourceType,
                Reason = SkipReason.Unsupported,
                ErrorCode = code,
            });

            AzureLog.ApplicationGatewayListenerSkipped(logger, gateway.Name, name, SkipReason.Unsupported, code);
        }
    }

    private static bool IsV2(string? tier) => tier is not null && V2Tiers.Contains(tier, StringComparer.OrdinalIgnoreCase);

    private static bool TryResolve(ApplicationGatewayRecord gateway, ApplicationGatewayListenerRecord listener, [NotNullWhen(true)] out ApplicationGatewayTlsPolicy? policy, out string code)
    {
        policy = null;
        code = string.Empty;

        // A profile overrides the policy of the gateway only when it has a policy of its own; a profile that holds only client authentication does not.
        if (listener.HasSslProfile)
        {
            if (listener.SslProfileName is not { } profileName)
            {
                code = "InvalidSslProfileReference";
                return false;
            }

            var profile = gateway.SslProfiles.FirstOrDefault(candidate => string.Equals(candidate.Name, profileName, StringComparison.OrdinalIgnoreCase));
            if (profile is null)
            {
                code = "UnknownSslProfile";
                return false;
            }

            if (profile.SslPolicy is { IsEmpty: false } profilePolicy)
            {
                return TryFromPolicy(profilePolicy, "profile", out policy, out code);
            }
        }

        if (gateway.SslPolicy is { IsEmpty: false } gatewayPolicy)
        {
            return TryFromPolicy(gatewayPolicy, "gateway", out policy, out code);
        }

        // No policy is set: the one the gateway reports as its default applies. A row that does not report one is not guessed at, because which policy is the default depends on the API version the gateway was created with.
        if (gateway.DefaultPredefinedSslPolicy is not { } defaultName)
        {
            code = "DefaultPolicyNotReported";
            return false;
        }

        return TryFromPredefined(defaultName, "default", out policy, out code);
    }

    private static bool TryFromPolicy(ApplicationGatewaySslPolicyRecord record, string source, [NotNullWhen(true)] out ApplicationGatewayTlsPolicy? policy, out string code)
    {
        policy = null;
        code = "UnreadablePolicy";

        if (record.PolicyType is null)
        {
            // A policy without a type is the older way of disabling single protocols, which says nothing of the lowest version.
            code = record.HasDisabledProtocols ? "UnsupportedPolicy" : "UnreadablePolicy";
            return false;
        }

        if (record.PolicyType.Equals("Predefined", StringComparison.OrdinalIgnoreCase))
        {
            return record.PolicyName is { } name ? TryFromPredefined(name, source, out policy, out code) : false;
        }

        var customV2 = record.PolicyType.Equals("CustomV2", StringComparison.OrdinalIgnoreCase);
        if (!customV2 && !record.PolicyType.Equals("Custom", StringComparison.OrdinalIgnoreCase))
        {
            code = "UnknownPolicyType";
            return false;
        }

        var minVersion = MinVersionOf(record.MinProtocolVersion);
        if (minVersion is null)
        {
            return false;
        }

        var ecdhe = customV2;
        var dhe = false;
        var rsa = false;
        foreach (var suite in record.CipherSuites)
        {
            if (suite.StartsWith("TLS_ECDHE_RSA_WITH_", StringComparison.Ordinal) || suite.StartsWith("TLS_ECDHE_ECDSA_WITH_", StringComparison.Ordinal)
                || suite is "TLS_AES_128_GCM_SHA256" or "TLS_AES_256_GCM_SHA384")
            {
                ecdhe = true;
            }
            else if (suite.StartsWith("TLS_DHE_RSA_WITH_", StringComparison.Ordinal) || suite.StartsWith("TLS_DHE_DSS_WITH_", StringComparison.Ordinal))
            {
                dhe = true;
            }
            else if (suite.StartsWith("TLS_RSA_WITH_", StringComparison.Ordinal))
            {
                rsa = true;
            }
            else
            {
                code = "UnknownCipherSuite";
                return false;
            }
        }

        // Only a CustomV2 policy can negotiate TLS 1.3, and when it starts at 1.3 the cipher suites of TLS 1.2 are not used.
        if (customV2 && minVersion == "1.3")
        {
            dhe = false;
            rsa = false;
        }

        if (!customV2 && minVersion == "1.3")
        {
            return false;
        }

        string[] keyExchanges = [.. new[] { ecdhe ? "ECDHE" : null, dhe ? "DHE" : null, rsa ? "RSA" : null }.OfType<string>()];
        if (keyExchanges.Length == 0)
        {
            return false;
        }

        policy = new ApplicationGatewayTlsPolicy(source, customV2 ? "CustomV2" : "Custom", null, minVersion, customV2, keyExchanges);
        return true;
    }

    private static bool TryFromPredefined(string name, string source, [NotNullWhen(true)] out ApplicationGatewayTlsPolicy? policy, out string code)
    {
        if (!Predefined.TryGetValue(name, out var known))
        {
            policy = null;
            code = "UnknownPredefinedPolicy";
            return false;
        }

        policy = new ApplicationGatewayTlsPolicy(source, "Predefined", name, known.MinVersion, known.Tls13, known.KeyExchanges);
        code = string.Empty;
        return true;
    }

    private static string? MinVersionOf(string? text) => text switch
    {
        not null when text.Equals("TLSv1_0", StringComparison.OrdinalIgnoreCase) => "1.0",
        not null when text.Equals("TLSv1_1", StringComparison.OrdinalIgnoreCase) => "1.1",
        not null when text.Equals("TLSv1_2", StringComparison.OrdinalIgnoreCase) => "1.2",
        not null when text.Equals("TLSv1_3", StringComparison.OrdinalIgnoreCase) => "1.3",
        _ => null,
    };

    private static CryptoAsset CreateAsset(
        ApplicationGatewayRecord gateway,
        ApplicationGatewayListenerRecord listener,
        string name,
        string resourceId,
        ApplicationGatewayTlsPolicy policy,
        string scopeId,
        string? scopeAccountId)
    {
        var weakest = policy.KeyExchanges.Contains("RSA") ? "RSA" : policy.KeyExchanges.Contains("DHE") ? "DHE" : "ECDHE";
        var properties = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            [Prefix + "id"] = gateway.Id,
            [Prefix + "listener"] = name,
            [Prefix + "tls.policySource"] = policy.Source,
            [Prefix + "tls.policyType"] = policy.Type,
            [Prefix + "tls.minVersion"] = policy.MinVersion,
            [Prefix + "tls.tls13"] = policy.Tls13 ? "yes" : "no",
            [Prefix + "tls.keyExchanges"] = string.Join(',', policy.KeyExchanges),
            [PostQuantumProperty] = "none documented as of " + PolicyDocumentationDate + " (" + PolicyDocumentation + ")",
        };

        if (policy.Name is not null)
        {
            properties[Prefix + "tls.policyName"] = policy.Name;
        }

        if (listener.SslProfileName is not null)
        {
            properties[Prefix + "tls.sslProfile"] = listener.SslProfileName;
        }

        return new CryptoAsset
        {
            Id = resourceId,
            Kind = CryptoAssetKind.Protocol,
            Name = gateway.Name + "/" + name,
            Location = new AssetLocation
            {
                ProviderId = ProviderId,
                ResourceId = resourceId,
                ResourceType = ListenerResourceType,
                AccountId = gateway.TenantId ?? scopeAccountId,
                ScopeId = scopeId,
                ParentResourceId = gateway.Id,
                Region = gateway.Location,
            },

            // One use for the listener, as there is one finding for a certificate: the weakest key exchange the policy allows. RSA key transport has no forward secrecy, so it is worse than DHE, and DHE than ECDHE. All of them are in the property.
            Algorithms =
            [
                new AlgorithmUse
                {
                    Algorithm = AlgorithmCatalog.TryGetByName(weakest, out var algorithm) ? algorithm : AlgorithmCatalog.Unknown(weakest),
                    Role = AlgorithmRole.KeyExchange,
                },
            ],

            // Only the provider can offer a post-quantum key exchange on a listener; the customer can narrow the versions and the cipher suites, which does not remove the key exchange.
            Remediability = Remediability.ProviderControlled,
            Properties = properties,
        };
    }
}

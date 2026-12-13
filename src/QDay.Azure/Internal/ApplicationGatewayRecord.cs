// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Text.Json;

namespace QDay.Azure.Internal;

/// <summary>One TLS listener certificate (<c>sslCertificates</c> entry) of an Application Gateway, as the query of <see cref="ResourceGraphQueries.ApplicationGateways"/> returns it.</summary>
internal sealed record ApplicationGatewayCertificateRecord
{
    /// <summary>Gets the position of the entry in the <c>sslCertificates</c> array, counting every element, from zero. It names an entry whose name is not valid.</summary>
    public int Index { get; init; }

    /// <summary>Gets the name of the certificate, or <see langword="null"/> unless it is 1 to 80 ASCII letters, digits, underscores, periods or hyphens. It is used in a resource ID, so nothing else is let through.</summary>
    public string? Name { get; init; }

    /// <summary>Gets the base64 text of <c>publicCertData</c>, or <see langword="null"/> when the entry has none (or it is empty or not text). It is not cleaned here, because base64 of a chain is longer than the text rule of <see cref="GraphJson"/> allows; <see cref="Pkcs7CertificateBundle"/> bounds and checks it.</summary>
    public string? PublicCertData { get; init; }

    /// <summary>Gets a value indicating whether the entry has a <c>keyVaultSecretId</c>, whatever it says.</summary>
    public bool HasKeyVaultSecret { get; init; }

    /// <summary>Gets the <c>keyVaultSecretId</c> as clean text (see <see cref="GraphJson.CleanText(string?)"/>), or <see langword="null"/> when there is none or it is not clean. It is not trusted: <see cref="KeyVaultCertificateReference.TryParse(string?, ResolvedEnvironment, out KeyVaultCertificateReference)"/> checks it before anything is read.</summary>
    public string? KeyVaultSecretId { get; init; }
}

/// <summary>An <c>sslPolicy</c> object of a gateway or of an SSL profile, as the query returns it. Every text is clean text (see <see cref="GraphJson.CleanText(string?)"/>) or <see langword="null"/>.</summary>
internal sealed record ApplicationGatewaySslPolicyRecord
{
    /// <summary>Gets the <c>policyType</c>: <c>Predefined</c>, <c>Custom</c> or <c>CustomV2</c> as the service writes it, or <see langword="null"/>.</summary>
    public string? PolicyType { get; init; }

    /// <summary>Gets the <c>policyName</c>, for example <c>AppGwSslPolicy20220101</c>, or <see langword="null"/>.</summary>
    public string? PolicyName { get; init; }

    /// <summary>Gets the <c>minProtocolVersion</c>, for example <c>TLSv1_2</c>, or <see langword="null"/>.</summary>
    public string? MinProtocolVersion { get; init; }

    /// <summary>Gets the <c>cipherSuites</c>, in the order the service returned them. An element that is not clean text is an empty string, which no cipher suite is.</summary>
    public IReadOnlyList<string> CipherSuites { get; init; } = [];

    /// <summary>Gets a value indicating whether <c>disabledSslProtocols</c> names at least one protocol.</summary>
    public bool HasDisabledProtocols { get; init; }

    /// <summary>Gets a value indicating whether the object says nothing of a policy: no type, name, minimum version or cipher suite, and no disabled protocol.</summary>
    public bool IsEmpty => PolicyType is null && PolicyName is null && MinProtocolVersion is null && CipherSuites.Count == 0 && !HasDisabledProtocols;
}

/// <summary>One SSL profile (<c>sslProfiles</c> entry) of an Application Gateway.</summary>
internal sealed record ApplicationGatewaySslProfileRecord
{
    /// <summary>Gets the name of the profile, or <see langword="null"/> when it is not a valid name.</summary>
    public string? Name { get; init; }

    /// <summary>Gets the listener-specific SSL policy of the profile, or <see langword="null"/> when it has none.</summary>
    public ApplicationGatewaySslPolicyRecord? SslPolicy { get; init; }
}

/// <summary>One HTTP listener (<c>httpListeners</c> entry) of an Application Gateway.</summary>
internal sealed record ApplicationGatewayListenerRecord
{
    /// <summary>Gets the position of the entry in the <c>httpListeners</c> array, counting every element, from zero. It names an entry whose name is not valid.</summary>
    public int Index { get; init; }

    /// <summary>Gets the name of the listener, or <see langword="null"/> unless it is 1 to 80 ASCII letters, digits, underscores, periods or hyphens.</summary>
    public string? Name { get; init; }

    /// <summary>Gets the <c>protocol</c> (<c>Http</c> or <c>Https</c>), or <see langword="null"/>.</summary>
    public string? Protocol { get; init; }

    /// <summary>Gets a value indicating whether the listener has an <c>sslProfile</c> reference, whatever it says.</summary>
    public bool HasSslProfile { get; init; }

    /// <summary>Gets the name of the SSL profile that the listener names (the last segment of <c>sslProfile.id</c>, when the segment before it is <c>sslProfiles</c>), or <see langword="null"/> when there is none or the reference has another shape.</summary>
    public string? SslProfileName { get; init; }
}

/// <summary>One Application Gateway as the query of <see cref="ResourceGraphQueries.ApplicationGateways"/> returns it.</summary>
internal sealed record ApplicationGatewayRecord
{
    private const string ResourceType = "applicationGateways";
    private const int MaxNameLength = 80;

    // Characters that give a path or a URL another meaning.
    private static readonly SearchValues<char> UnsafeSegmentCharacters = SearchValues.Create("?#%\\\"<>");

    /// <summary>Gets the Resource Manager ID of the gateway, <c>/subscriptions/{guid}/resourceGroups/{group}/providers/Microsoft.Network/applicationGateways/{name}</c>. The row is dropped unless it has this shape and its subscription is the row's <c>subscriptionId</c>.</summary>
    public required string Id { get; init; }

    /// <summary>Gets the gateway name: the last segment of the ID.</summary>
    public required string Name { get; init; }

    /// <summary>Gets the Azure region, if the row has one.</summary>
    public string? Location { get; init; }

    /// <summary>Gets the subscription ID in lower case.</summary>
    public required string SubscriptionId { get; init; }

    /// <summary>Gets the tenant ID, if the row has one.</summary>
    public string? TenantId { get; init; }

    /// <summary>Gets the TLS listener certificates, in the order the service returned them.</summary>
    public required IReadOnlyList<ApplicationGatewayCertificateRecord> Certificates { get; init; }

    /// <summary>Gets the tier of the SKU (<c>Standard_v2</c>, <c>WAF</c> and so on), or <see langword="null"/> when the row does not say.</summary>
    public string? SkuTier { get; init; }

    /// <summary>Gets the <c>sslPolicy</c> of the gateway, or <see langword="null"/> when the row has none.</summary>
    public ApplicationGatewaySslPolicyRecord? SslPolicy { get; init; }

    /// <summary>Gets the read-only <c>defaultPredefinedSslPolicy</c>: the policy that applies when the gateway sets none, or <see langword="null"/> when the row does not say.</summary>
    public string? DefaultPredefinedSslPolicy { get; init; }

    /// <summary>Gets the SSL profiles, in the order the service returned them.</summary>
    public IReadOnlyList<ApplicationGatewaySslProfileRecord> SslProfiles { get; init; } = [];

    /// <summary>Gets the HTTP listeners, in the order the service returned them.</summary>
    public IReadOnlyList<ApplicationGatewayListenerRecord> HttpListeners { get; init; } = [];

    /// <summary>Checks the name of a listener certificate: 1 to 80 ASCII letters, digits, underscores, periods or hyphens.</summary>
    /// <param name="name">The name to check.</param>
    /// <returns><see langword="true"/> when the name is valid.</returns>
    public static bool IsValidCertificateName(ReadOnlySpan<char> name) => IsValidName(name);

    /// <summary>
    /// Reads one row. A row is dropped (and the method returns <see langword="false"/>) unless its <c>id</c> is a gateway ID of the shape above, with a segment text that is clean
    /// (see <see cref="GraphJson.CleanText(string?)"/>), a gateway name of 1 to 80 ASCII letters, digits, underscores, periods or hyphens, and a subscription that equals the
    /// row's <c>subscriptionId</c> (a GUID). Everything else in the row is read tolerantly.
    /// </summary>
    /// <param name="row">The row, a JSON object.</param>
    /// <param name="record">The gateway, or <see langword="null"/> when the row is dropped.</param>
    /// <returns><see langword="true"/> when the row was read.</returns>
    public static bool TryRead(JsonElement row, [NotNullWhen(true)] out ApplicationGatewayRecord? record)
    {
        record = null;

        var id = GraphJson.GetString(row, "id");
        if (id is null || !GuidText.TryNormalize(GraphJson.GetString(row, "subscriptionId"), out var subscriptionId) || !TryParseId(id, subscriptionId, out var name))
        {
            return false;
        }

        record = new ApplicationGatewayRecord
        {
            Id = id,
            Name = name,
            Location = GraphJson.GetString(row, "location"),
            SubscriptionId = subscriptionId,
            TenantId = GraphJson.GetString(row, "tenantId"),
            Certificates = ReadCertificates(row),
            SkuTier = GraphJson.GetString(row, "skuTier"),
            SslPolicy = ReadPolicy(row, "sslPolicy"),
            DefaultPredefinedSslPolicy = GraphJson.GetString(row, "defaultPredefinedSslPolicy"),
            SslProfiles = ReadProfiles(row),
            HttpListeners = ReadListeners(row),
        };
        return true;
    }

    private static bool TryParseId(string id, string subscriptionId, [NotNullWhen(true)] out string? name)
    {
        name = null;

        // "", subscriptions, {guid}, resourceGroups, {group}, providers, Microsoft.Network, applicationGateways, {name}
        var segments = id.Split('/');
        if (segments.Length != 9
            || segments[0].Length != 0
            || !segments[1].Equals("subscriptions", StringComparison.OrdinalIgnoreCase)
            || !GuidText.TryNormalize(segments[2], out var idSubscription)
            || !string.Equals(idSubscription, subscriptionId, StringComparison.Ordinal)
            || !segments[3].Equals("resourceGroups", StringComparison.OrdinalIgnoreCase)
            || !IsSafeSegment(segments[4])
            || !segments[5].Equals("providers", StringComparison.OrdinalIgnoreCase)
            || !segments[6].Equals("Microsoft.Network", StringComparison.OrdinalIgnoreCase)
            || !segments[7].Equals(ResourceType, StringComparison.OrdinalIgnoreCase)
            || !IsValidName(segments[8]))
        {
            return false;
        }

        name = segments[8];
        return true;
    }

    private static List<ApplicationGatewayCertificateRecord> ReadCertificates(JsonElement row)
    {
        var certificates = new List<ApplicationGatewayCertificateRecord>();
        if (row.ValueKind != JsonValueKind.Object || !row.TryGetProperty("sslCertificates", out var array) || array.ValueKind != JsonValueKind.Array)
        {
            return certificates;
        }

        var index = -1;
        foreach (var entry in array.EnumerateArray())
        {
            index++;
            if (entry.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            var name = GraphJson.GetString(entry, "name");
            string? publicCertData = null;
            string? keyVaultSecretId = null;
            var hasKeyVaultSecret = false;
            if (entry.TryGetProperty("properties", out var properties) && properties.ValueKind == JsonValueKind.Object)
            {
                publicCertData = GetLongString(properties, "publicCertData");
                var secret = GetLongString(properties, "keyVaultSecretId");
                hasKeyVaultSecret = secret is not null;
                keyVaultSecretId = GraphJson.CleanText(secret);
            }

            certificates.Add(new ApplicationGatewayCertificateRecord
            {
                Index = index,
                Name = name is not null && IsValidName(name) ? name : null,
                PublicCertData = publicCertData,
                HasKeyVaultSecret = hasKeyVaultSecret,
                KeyVaultSecretId = keyVaultSecretId,
            });
        }

        return certificates;
    }

    private static ApplicationGatewaySslPolicyRecord? ReadPolicy(JsonElement parent, string name)
    {
        if (parent.ValueKind != JsonValueKind.Object || !parent.TryGetProperty(name, out var policy) || policy.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        var cipherSuites = new List<string>();
        if (policy.TryGetProperty("cipherSuites", out var suites) && suites.ValueKind == JsonValueKind.Array)
        {
            foreach (var suite in suites.EnumerateArray())
            {
                cipherSuites.Add(suite.ValueKind == JsonValueKind.String ? GraphJson.CleanText(suite.GetString()) ?? string.Empty : string.Empty);
            }
        }

        return new ApplicationGatewaySslPolicyRecord
        {
            PolicyType = GraphJson.GetString(policy, "policyType"),
            PolicyName = GraphJson.GetString(policy, "policyName"),
            MinProtocolVersion = GraphJson.GetString(policy, "minProtocolVersion"),
            CipherSuites = cipherSuites,
            HasDisabledProtocols = policy.TryGetProperty("disabledSslProtocols", out var disabled) && disabled.ValueKind == JsonValueKind.Array && disabled.GetArrayLength() > 0,
        };
    }

    private static List<ApplicationGatewaySslProfileRecord> ReadProfiles(JsonElement row)
    {
        var profiles = new List<ApplicationGatewaySslProfileRecord>();
        if (row.ValueKind != JsonValueKind.Object || !row.TryGetProperty("sslProfiles", out var array) || array.ValueKind != JsonValueKind.Array)
        {
            return profiles;
        }

        foreach (var entry in array.EnumerateArray())
        {
            if (entry.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            var name = GraphJson.GetString(entry, "name");
            profiles.Add(new ApplicationGatewaySslProfileRecord
            {
                Name = name is not null && IsValidName(name) ? name : null,
                SslPolicy = entry.TryGetProperty("properties", out var properties) ? ReadPolicy(properties, "sslPolicy") : null,
            });
        }

        return profiles;
    }

    private static List<ApplicationGatewayListenerRecord> ReadListeners(JsonElement row)
    {
        var listeners = new List<ApplicationGatewayListenerRecord>();
        if (row.ValueKind != JsonValueKind.Object || !row.TryGetProperty("httpListeners", out var array) || array.ValueKind != JsonValueKind.Array)
        {
            return listeners;
        }

        var index = -1;
        foreach (var entry in array.EnumerateArray())
        {
            index++;
            if (entry.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            var name = GraphJson.GetString(entry, "name");
            string? protocol = null;
            var hasProfile = false;
            string? profileName = null;
            if (entry.TryGetProperty("properties", out var properties) && properties.ValueKind == JsonValueKind.Object)
            {
                protocol = GraphJson.GetString(properties, "protocol");
                if (properties.TryGetProperty("sslProfile", out var profile) && profile.ValueKind == JsonValueKind.Object)
                {
                    hasProfile = true;
                    profileName = ProfileNameOf(GraphJson.GetString(profile, "id"));
                }
            }

            listeners.Add(new ApplicationGatewayListenerRecord
            {
                Index = index,
                Name = name is not null && IsValidName(name) ? name : null,
                Protocol = protocol,
                HasSslProfile = hasProfile,
                SslProfileName = profileName,
            });
        }

        return listeners;
    }

    // The ID of a profile ends with /sslProfiles/{name}. Anything else is not a reference that can be followed.
    private static string? ProfileNameOf(string? id)
    {
        if (id is null)
        {
            return null;
        }

        var segments = id.Split('/');
        return segments.Length >= 2 && segments[^2].Equals("sslProfiles", StringComparison.OrdinalIgnoreCase) && IsValidName(segments[^1]) ? segments[^1] : null;
    }

    // A string property of any length (the caller bounds it), or null when it is absent, not a string or empty.
    private static string? GetLongString(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String && value.GetString() is { Length: > 0 } text ? text : null;

    private static bool IsValidName(ReadOnlySpan<char> name)
    {
        if (name.Length is 0 or > MaxNameLength)
        {
            return false;
        }

        foreach (var c in name)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-'))
            {
                return false;
            }
        }

        return true;
    }

    // The resource group is service-controlled text that goes into IDs: clean text, and none of the characters that give a path or a URL another meaning.
    private static bool IsSafeSegment(string segment) =>
        GraphJson.CleanText(segment) is not null && segment.AsSpan().IndexOfAny(UnsafeSegmentCharacters) < 0;
}

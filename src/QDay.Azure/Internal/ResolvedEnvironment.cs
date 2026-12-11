// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Identity;
using Azure.ResourceManager;

namespace QDay.Azure.Internal;

/// <summary>
/// The validated environment a scan talks to: the SDK's <c>ArmEnvironment</c>, the Resource Manager host that the read-only guard
/// allows, the one token scope the Resource Manager client may ask for, the DNS suffix of the environment's vaults and the two token scopes the Key Vault client
/// may ask for. It is immutable. <see cref="AzureSettings"/> creates it once from the options; everything else in the provider reads it.
/// Nothing in it comes from a response of the service.
/// </summary>
internal sealed class ResolvedEnvironment
{
    private const int HttpsPort = 443;
    private const int MaxSuffixLength = 200;
    private const int MaxLabelLength = 63;
    private const int MaxTextInMessage = 64;

    // The three environments that QDay knows, compared with the SDK's own equality. Declared before the instances below, which use it.
    private static readonly BuiltIn[] BuiltIns =
    [
        new(ArmEnvironment.AzurePublicCloud, "vault.azure.net", AzureAuthorityHosts.AzurePublicCloud),
        new(ArmEnvironment.AzureGovernment, "vault.usgovcloudapi.net", AzureAuthorityHosts.AzureGovernment),
        new(ArmEnvironment.AzureChina, "vault.azure.cn", AzureAuthorityHosts.AzureChina),
    ];

    private ResolvedEnvironment(ArmEnvironment armEnvironment, string resourceManagerHost, string vaultSuffix, Uri? authorityHost)
    {
        ArmEnvironment = armEnvironment;
        ResourceManagerHost = resourceManagerHost;
        ResourceManagerScope = armEnvironment.DefaultScope;
        VaultSuffix = vaultSuffix;
        KeyVaultScopes = Array.AsReadOnly(["https://" + vaultSuffix + "/.default", "https://" + vaultSuffix + "//.default"]);
        AuthorityHost = authorityHost;
    }

    /// <summary>Gets the public cloud: <c>ArmEnvironment.AzurePublicCloud</c> with the suffix <c>vault.azure.net</c>.</summary>
    public static ResolvedEnvironment Public { get; } = Create(ArmEnvironment.AzurePublicCloud, null, "environment");

    /// <summary>Gets the US Government cloud: <c>ArmEnvironment.AzureGovernment</c> with the suffix <c>vault.usgovcloudapi.net</c>.</summary>
    public static ResolvedEnvironment UsGovernment { get; } = Create(ArmEnvironment.AzureGovernment, null, "environment");

    /// <summary>Gets the China cloud: <c>ArmEnvironment.AzureChina</c> with the suffix <c>vault.azure.cn</c>.</summary>
    public static ResolvedEnvironment China { get; } = Create(ArmEnvironment.AzureChina, null, "environment");

    /// <summary>Gets the SDK environment that the Resource Manager client is built with, unchanged from what the caller gave.</summary>
    public ArmEnvironment ArmEnvironment { get; }

    /// <summary>Gets the Resource Manager host, as <see cref="Uri.IdnHost"/> gives it (lower case ASCII). It is the only host the Resource Manager guard allows.</summary>
    public string ResourceManagerHost { get; }

    /// <summary>Gets the one scope the Resource Manager client may ask the credential for: <c>DefaultScope</c> of <see cref="ArmEnvironment"/>.</summary>
    public string ResourceManagerScope { get; }

    /// <summary>Gets the DNS suffix of the vaults, in lower case and without a leading dot, for example <c>vault.azure.net</c>.</summary>
    public string VaultSuffix { get; }

    /// <summary>Gets the two scopes the Key Vault client may ask the credential for: <c>https://{suffix}/.default</c> and <c>https://{suffix}//.default</c>.</summary>
    public IReadOnlyList<string> KeyVaultScopes { get; }

    /// <summary>Gets the sign-in authority of the default credential, or <see langword="null"/> when the environment is not one of the three built-in ones.</summary>
    public Uri? AuthorityHost { get; }

    /// <summary>Validates an environment and its vault suffix.</summary>
    /// <param name="armEnvironment">The SDK environment. <c>default</c> is refused.</param>
    /// <param name="vaultDnsSuffix">The vault suffix, or <see langword="null"/> to use the one of a built-in environment.</param>
    /// <param name="paramName">The name that the <see cref="ArgumentException"/> carries.</param>
    /// <returns>The environment.</returns>
    /// <exception cref="ArgumentException">A value is not valid, or the environment is not a built-in one and has no suffix; the message names the value.</exception>
    public static ResolvedEnvironment Create(ArmEnvironment armEnvironment, string? vaultDnsSuffix, string paramName)
    {
        // Everything is checked before the value is compared with anything: default(ArmEnvironment) holds a null endpoint and a null audience.
        var host = CheckEndpoint(armEnvironment, paramName);

        if (!IsPrintableAscii(armEnvironment.Audience))
        {
            throw new ArgumentException("ArmEnvironment.Audience must hold only printable ASCII characters without white space.", paramName);
        }

        var builtIn = FindBuiltIn(armEnvironment);

        string suffix;
        if (vaultDnsSuffix is not null)
        {
            suffix = NormalizeSuffix(vaultDnsSuffix, paramName);
        }
        else if (builtIn is not null)
        {
            suffix = builtIn.VaultSuffix;
        }
        else
        {
            throw new ArgumentException(
                "KeyVaultDnsSuffix must be set when ArmEnvironment is not one of the built-in environments (AzurePublicCloud, AzureGovernment, AzureChina): it is the DNS suffix under which the vaults of the environment live.",
                paramName);
        }

        if (string.Equals(suffix, host, StringComparison.Ordinal) || suffix.EndsWith("." + host, StringComparison.Ordinal))
        {
            throw new ArgumentException(
                "KeyVaultDnsSuffix must not be the Resource Manager host of ArmEnvironment.Endpoint or lie under it: a vault host would then be the host of the Resource Manager guard.",
                paramName);
        }

        if (VaultNames.TryGetName(host, suffix, out _))
        {
            throw new ArgumentException(
                "The Resource Manager host of ArmEnvironment.Endpoint must not be a vault host of KeyVaultDnsSuffix: the two guards would allow the same host.",
                paramName);
        }

        return new ResolvedEnvironment(armEnvironment, host, suffix, builtIn?.AuthorityHost);
    }

    /// <summary>
    /// Returns whether <paramref name="candidate"/> is the environment that this one was made from, compared exactly: the <c>AbsoluteUri</c> of the endpoint (so the host in other casing is the same, but user information,
    /// a port, a query and a fragment count) and the audience, both ordinally. This is stricter than the SDK's <c>==</c>, which compares the endpoint as a <see cref="Uri"/> and so ignores user information and a fragment.
    /// A <see langword="null"/> value, a <c>default</c> value and a relative endpoint are not the same.
    /// </summary>
    /// <param name="candidate">The value to compare, for example the <c>Environment</c> that a callback left on the client options.</param>
    /// <returns><see langword="true"/> when it is the same environment.</returns>
    public bool IsSameAs(ArmEnvironment? candidate) =>
        candidate is { } value
        && value.Endpoint is { IsAbsoluteUri: true } endpoint
        && value.Audience is { } audience
        && string.Equals(endpoint.AbsoluteUri, ArmEnvironment.Endpoint.AbsoluteUri, StringComparison.Ordinal)
        && string.Equals(audience, ArmEnvironment.Audience, StringComparison.Ordinal);

    /// <summary>Returns whether <paramref name="idnHost"/> is exactly <c>{vault name}.{suffix}</c> of this environment.</summary>
    /// <param name="idnHost">The host, as <see cref="Uri.IdnHost"/> gives it.</param>
    /// <returns><see langword="true"/> when the host is a vault host of the environment.</returns>
    public bool IsVaultHost(string? idnHost) => VaultNames.TryGetName(idnHost, VaultSuffix, out _);

    /// <summary>Checks that a text is a DNS suffix of one or more labels: a label is 1 to 63 characters of <c>a</c>-<c>z</c>, <c>0</c>-<c>9</c> and <c>-</c> and neither starts nor ends with <c>-</c>.</summary>
    /// <param name="text">The text, in lower case, without a leading dot.</param>
    /// <param name="minimumLabels">How many labels there must be at least.</param>
    /// <returns><see langword="true"/> when the text has the shape.</returns>
    internal static bool IsDnsName(ReadOnlySpan<char> text, int minimumLabels)
    {
        var labels = 0;
        while (true)
        {
            var dot = text.IndexOf('.');
            var label = dot < 0 ? text : text[..dot];
            if (!IsDnsLabel(label))
            {
                return false;
            }

            labels++;
            if (dot < 0)
            {
                return labels >= minimumLabels;
            }

            text = text[(dot + 1)..];
        }
    }

    private static bool IsDnsLabel(ReadOnlySpan<char> label)
    {
        if (label.Length is 0 or > MaxLabelLength || label[0] == '-' || label[^1] == '-')
        {
            return false;
        }

        foreach (var c in label)
        {
            if (!(c is >= 'a' and <= 'z') && !char.IsAsciiDigit(c) && c != '-')
            {
                return false;
            }
        }

        return true;
    }

    private static string CheckEndpoint(ArmEnvironment environment, string paramName)
    {
        var endpoint = environment.Endpoint;
        if (endpoint is null)
        {
            throw new ArgumentException(
                "ArmEnvironment is not set (it is default). Use ArmEnvironment.AzurePublicCloud, AzureGovernment or AzureChina, or new ArmEnvironment(endpoint, audience).",
                paramName);
        }

        if (!endpoint.IsAbsoluteUri)
        {
            throw new ArgumentException("ArmEnvironment.Endpoint must be an absolute URI.", paramName);
        }

        if (!VaultNames.IsAscii(endpoint.OriginalString) || !VaultNames.IsAscii(endpoint.IdnHost))
        {
            throw new ArgumentException("ArmEnvironment.Endpoint must hold only ASCII characters, its host included.", paramName);
        }

        if (!string.Equals(endpoint.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal))
        {
            throw new ArgumentException("ArmEnvironment.Endpoint must use https.", paramName);
        }

        if (endpoint.Port != HttpsPort)
        {
            throw new ArgumentException("ArmEnvironment.Endpoint must use the default https port: it must not name another port.", paramName);
        }

        if (endpoint.UserInfo.Length != 0)
        {
            throw new ArgumentException("ArmEnvironment.Endpoint must not carry user information.", paramName);
        }

        if (!string.Equals(endpoint.AbsolutePath, "/", StringComparison.Ordinal))
        {
            throw new ArgumentException("ArmEnvironment.Endpoint must have no path beyond /.", paramName);
        }

        if (endpoint.Query.Length != 0 || endpoint.Fragment.Length != 0)
        {
            throw new ArgumentException("ArmEnvironment.Endpoint must have no query and no fragment.", paramName);
        }

        // The host must be a DNS name of two or more labels without a trailing dot: with a dot at its end the collision rules of Create would compare the wrong text.
        // This also refuses an IPv6 literal and a host of one label.
        var host = endpoint.IdnHost;
        if (!IsDnsName(host, 2))
        {
            throw new ArgumentException("ArmEnvironment.Endpoint must have a host that is a DNS name of two or more labels (a-z, 0-9 and -) without a trailing dot.", paramName);
        }

        return host;
    }

    private static bool IsPrintableAscii(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        foreach (var c in text)
        {
            if (c is < '!' or > '~')
            {
                return false;
            }
        }

        return true;
    }

    private static string NormalizeSuffix(string text, string paramName)
    {
        var shown = Printable(text) ? $" (\"{text}\")" : string.Empty;
        var reason = FindSuffixProblem(text, out var suffix);
        if (reason is not null)
        {
            throw new ArgumentException($"KeyVaultDnsSuffix{shown} is not a DNS suffix for vaults: {reason}.", paramName);
        }

        return suffix;
    }

    private static string? FindSuffixProblem(string text, out string suffix)
    {
        suffix = string.Empty;
        if (!VaultNames.IsAscii(text))
        {
            return "it must hold only ASCII characters";
        }

        var span = text.AsSpan();
        if (span.Length > 0 && span[0] == '.')
        {
            span = span[1..];
        }

        if (span.Length > MaxSuffixLength)
        {
            return $"it must be at most {MaxSuffixLength} characters";
        }

        var lower = span.ToString().ToLowerInvariant();
        if (!IsDnsName(lower, 2))
        {
            return "it must be two or more labels separated by single dots, each 1 to 63 characters of a-z, 0-9 and -, not starting or ending with -, with no scheme, slash, port, wildcard or white space";
        }

        suffix = lower;
        return null;
    }

    private static bool Printable(string text)
    {
        if (text.Length is 0 or > MaxTextInMessage)
        {
            return false;
        }

        foreach (var c in text)
        {
            if (c is < ' ' or > '~')
            {
                return false;
            }
        }

        return true;
    }

    private static BuiltIn? FindBuiltIn(ArmEnvironment environment)
    {
        foreach (var candidate in BuiltIns)
        {
            if (environment == candidate.Environment)
            {
                return candidate;
            }
        }

        return null;
    }

    private sealed record BuiltIn(ArmEnvironment Environment, string VaultSuffix, Uri AuthorityHost);
}

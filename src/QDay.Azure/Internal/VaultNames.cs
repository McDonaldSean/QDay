// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;

namespace QDay.Azure.Internal;

/// <summary>
/// The one implementation of what a Key Vault name, host and URI look like. The target factory, <c>AzureKeyVault.FromUri</c>, the read-only
/// guard and the Resource Graph row parser all use it, so that they cannot disagree.
/// A host matches only as written: <see cref="Uri.IdnHost"/> is compared ordinally, a Unicode look-alike or a punycode label never matches,
/// and a URI that was written with any non-ASCII character is refused even when the framework would have mapped it to a plain host.
/// </summary>
internal static class VaultNames
{
    private const int MinNameLength = 3;
    private const int MaxNameLength = 24;
    private const int HttpsPort = 443;
    private const int MaxCertificateNameLength = 127;
    private const int CertificateVersionLength = 32;

    /// <summary>Checks a vault name: 3 to 24 lower-case letters, digits and hyphens, starting with a letter, ending with a letter or digit, no two hyphens in a row.</summary>
    /// <param name="name">The name to check.</param>
    /// <returns><see langword="true"/> when the name is valid.</returns>
    public static bool IsValidName(ReadOnlySpan<char> name)
    {
        if (name.Length is < MinNameLength or > MaxNameLength || !IsLowerLetter(name[0]) || !(IsLowerLetter(name[^1]) || char.IsAsciiDigit(name[^1])))
        {
            return false;
        }

        var previousWasHyphen = false;
        foreach (var c in name)
        {
            if (c == '-')
            {
                if (previousWasHyphen)
                {
                    return false;
                }

                previousWasHyphen = true;
            }
            else if (IsLowerLetter(c) || char.IsAsciiDigit(c))
            {
                previousWasHyphen = false;
            }
            else
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Checks the shape of a certificate name: 1 to 127 characters, each an ASCII letter or digit or a hyphen. This is the one implementation of the
    /// pattern <c>^[0-9A-Za-z-]{1,127}$</c>, which is also the rule for the name of a key: the read-only guard uses it for the path of a request and the certificate reader and the key reader use it for every name a
    /// vault lists. It does not look at the reserved names <c>issuers</c> and <c>contacts</c>; both callers check those separately.
    /// </summary>
    /// <param name="name">The name to check.</param>
    /// <returns><see langword="true"/> when the name has the shape of a certificate name.</returns>
    public static bool IsValidCertificateName(ReadOnlySpan<char> name)
    {
        if (name.Length is 0 or > MaxCertificateNameLength)
        {
            return false;
        }

        foreach (var c in name)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c != '-')
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Checks the shape of a certificate version ID: exactly 32 hexadecimal digits. The read-only guard and the certificate reader both use it.</summary>
    /// <param name="version">The version ID to check.</param>
    /// <returns><see langword="true"/> when the text is 32 hexadecimal digits.</returns>
    public static bool IsValidCertificateVersion(ReadOnlySpan<char> version)
    {
        if (version.Length != CertificateVersionLength)
        {
            return false;
        }

        foreach (var c in version)
        {
            if (!char.IsAsciiHexDigit(c))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Checks that <paramref name="idnHost"/> is exactly <c>{name}.{suffix}</c> for the environment's suffix and returns the name.</summary>
    /// <param name="idnHost">The host, as <see cref="Uri.IdnHost"/> gives it.</param>
    /// <param name="environment">The environment whose suffix must match.</param>
    /// <param name="name">The vault name, or an empty string.</param>
    /// <returns><see langword="true"/> when the host is a vault host of the environment.</returns>
    public static bool TryGetName(string? idnHost, ResolvedEnvironment environment, out string name) =>
        TryGetName(idnHost, environment.VaultSuffix, out name);

    /// <summary>Checks that <paramref name="idnHost"/> is exactly <c>{name}.{suffix}</c> and returns the name.</summary>
    /// <param name="idnHost">The host, as <see cref="Uri.IdnHost"/> gives it.</param>
    /// <param name="suffix">The vault suffix in lower case without a leading dot, as <see cref="ResolvedEnvironment.VaultSuffix"/> holds it.</param>
    /// <param name="name">The vault name, or an empty string.</param>
    /// <returns><see langword="true"/> when the host is a vault host of the suffix.</returns>
    public static bool TryGetName(string? idnHost, string suffix, out string name)
    {
        name = string.Empty;
        if (idnHost is null)
        {
            return false;
        }

        var nameLength = idnHost.Length - suffix.Length - 1;
        if (nameLength < MinNameLength
            || idnHost[nameLength] != '.'
            || !idnHost.AsSpan(nameLength + 1).SequenceEqual(suffix.AsSpan())
            || !IsValidName(idnHost.AsSpan(0, nameLength)))
        {
            return false;
        }

        name = idnHost[..nameLength];
        return true;
    }

    /// <summary>Returns whether <paramref name="idnHost"/> is a vault host of the environment.</summary>
    /// <param name="idnHost">The host, as <see cref="Uri.IdnHost"/> gives it.</param>
    /// <param name="environment">The environment whose suffix must match.</param>
    /// <returns><see langword="true"/> when the host is a vault host of the environment.</returns>
    public static bool IsVaultHost(string? idnHost, ResolvedEnvironment environment) => TryGetName(idnHost, environment, out _);

    /// <summary>
    /// Checks the shape of a vault URI without knowing the environment: absolute, <c>https</c>, the default port, no user information, a path of <c>/</c>,
    /// no query, no fragment, only ASCII characters, and a host whose first label is a valid vault name followed by at least one more label (each a valid DNS label).
    /// A trailing slash is allowed. Whether the host belongs to the configured environment is decided where the settings are known.
    /// </summary>
    /// <param name="uri">The URI to check.</param>
    /// <param name="host">The host, for example <c>kv-example.vault.azure.net</c>.</param>
    /// <returns><see langword="true"/> when the URI has the shape of a vault URI.</returns>
    public static bool TryParseVaultUriShape([NotNullWhen(true)] Uri? uri, out string host)
    {
        host = string.Empty;

        if (uri is null
            || !uri.IsAbsoluteUri
            || !IsAscii(uri.OriginalString)
            || !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal)
            || uri.Port != HttpsPort
            || uri.UserInfo.Length != 0
            || !string.Equals(uri.AbsolutePath, "/", StringComparison.Ordinal)
            || uri.Query.Length != 0
            || uri.Fragment.Length != 0)
        {
            return false;
        }

        var idnHost = uri.IdnHost;
        var dot = idnHost.IndexOf('.', StringComparison.Ordinal);
        if (dot < 0 || !IsValidName(idnHost.AsSpan(0, dot)) || !ResolvedEnvironment.IsDnsName(idnHost.AsSpan(dot + 1), 1))
        {
            return false;
        }

        host = idnHost;
        return true;
    }

    /// <summary>Like <see cref="TryParseVaultUriShape(Uri?, out string)"/>, and also requires the host to be a vault host of <paramref name="environment"/>.</summary>
    /// <param name="uri">The URI to check.</param>
    /// <param name="environment">The environment the host must belong to.</param>
    /// <param name="host">The host.</param>
    /// <returns><see langword="true"/> when the URI is a vault URI of that environment.</returns>
    public static bool TryParseVaultUri([NotNullWhen(true)] Uri? uri, ResolvedEnvironment environment, out string host)
    {
        if (TryParseVaultUriShape(uri, out host) && IsVaultHost(host, environment))
        {
            return true;
        }

        host = string.Empty;
        return false;
    }

    /// <summary>Returns whether every character of <paramref name="text"/> is ASCII.</summary>
    /// <param name="text">The text to check.</param>
    /// <returns><see langword="true"/> when the text is ASCII only.</returns>
    public static bool IsAscii(string text) => System.Text.Ascii.IsValid(text);

    private static bool IsLowerLetter(char c) => c is >= 'a' and <= 'z';
}

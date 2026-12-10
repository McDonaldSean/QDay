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

    /// <summary>Checks that <paramref name="idnHost"/> is exactly <c>{name}.{suffix}</c> for the cloud's suffix and returns the name.</summary>
    /// <param name="idnHost">The host, as <see cref="Uri.IdnHost"/> gives it.</param>
    /// <param name="cloud">The cloud whose suffix must match.</param>
    /// <param name="name">The vault name, or an empty string.</param>
    /// <returns><see langword="true"/> when the host is a vault host of the cloud.</returns>
    public static bool TryGetName(string? idnHost, AzureCloud cloud, out string name)
    {
        name = string.Empty;
        if (idnHost is null)
        {
            return false;
        }

        var suffix = AzureEndpoints.GetVaultSuffix(cloud);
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

    /// <summary>Returns whether <paramref name="idnHost"/> is a vault host of the cloud.</summary>
    /// <param name="idnHost">The host, as <see cref="Uri.IdnHost"/> gives it.</param>
    /// <param name="cloud">The cloud whose suffix must match.</param>
    /// <returns><see langword="true"/> when the host is a vault host of the cloud.</returns>
    public static bool IsVaultHost(string? idnHost, AzureCloud cloud) => TryGetName(idnHost, cloud, out _);

    /// <summary>Finds the cloud whose suffix <paramref name="idnHost"/> carries.</summary>
    /// <param name="idnHost">The host, as <see cref="Uri.IdnHost"/> gives it.</param>
    /// <param name="cloud">The cloud.</param>
    /// <returns><see langword="true"/> when the host is a vault host of one of the clouds.</returns>
    public static bool TryGetCloud(string? idnHost, out AzureCloud cloud)
    {
        foreach (var candidate in AzureEndpoints.Clouds)
        {
            if (IsVaultHost(idnHost, candidate))
            {
                cloud = candidate;
                return true;
            }
        }

        cloud = default;
        return false;
    }

    /// <summary>
    /// Checks the rules for a vault URI: absolute, <c>https</c>, the default port, no user information, a path of <c>/</c>, no query, no fragment,
    /// only ASCII characters, and a host that is a vault host of one of the three clouds. A trailing slash is allowed.
    /// </summary>
    /// <param name="uri">The URI to check.</param>
    /// <param name="host">The host, for example <c>kv-example.vault.azure.net</c>.</param>
    /// <param name="cloud">The cloud the host belongs to.</param>
    /// <returns><see langword="true"/> when the URI is a vault URI.</returns>
    public static bool TryParseVaultUri([NotNullWhen(true)] Uri? uri, out string host, out AzureCloud cloud)
    {
        host = string.Empty;
        cloud = default;

        if (uri is null
            || !uri.IsAbsoluteUri
            || !IsAscii(uri.OriginalString)
            || !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal)
            || uri.Port != HttpsPort
            || uri.UserInfo.Length != 0
            || !string.Equals(uri.AbsolutePath, "/", StringComparison.Ordinal)
            || uri.Query.Length != 0
            || uri.Fragment.Length != 0
            || !TryGetCloud(uri.IdnHost, out cloud))
        {
            return false;
        }

        host = uri.IdnHost;
        return true;
    }

    /// <summary>Like <see cref="TryParseVaultUri(Uri?, out string, out AzureCloud)"/>, and also requires the host to belong to <paramref name="expectedCloud"/>.</summary>
    /// <param name="uri">The URI to check.</param>
    /// <param name="expectedCloud">The cloud the host must belong to.</param>
    /// <param name="host">The host.</param>
    /// <returns><see langword="true"/> when the URI is a vault URI of that cloud.</returns>
    public static bool TryParseVaultUri([NotNullWhen(true)] Uri? uri, AzureCloud expectedCloud, out string host)
    {
        if (TryParseVaultUri(uri, out host, out var cloud) && cloud == expectedCloud)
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

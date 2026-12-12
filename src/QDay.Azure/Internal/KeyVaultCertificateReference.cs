// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Buffers;

namespace QDay.Azure.Internal;

/// <summary>
/// The certificate of a Key Vault that a listener certificate of an Application Gateway names: a vault host of the configured environment, a certificate name and, when the
/// reference has one, a version. The secret of a Key Vault certificate has the name of the certificate, so a <c>keyVaultSecretId</c> names the certificate too.
/// </summary>
/// <param name="Host">The vault host in lower case, for example <c>kv-example.vault.azure.net</c>. It has passed <see cref="VaultNames.TryParseVaultUri(Uri?, ResolvedEnvironment, out string)"/>.</param>
/// <param name="Name">The certificate name. It has passed <see cref="VaultNames.IsValidCertificateName(ReadOnlySpan{char})"/> and is not one of the reserved names.</param>
/// <param name="Version">The version, 32 hexadecimal digits, or <see langword="null"/> for the current version.</param>
internal readonly record struct KeyVaultCertificateReference(string Host, string Name, string? Version)
{
    private const string SecretsSegment = "secrets";
    private const string HttpsPrefix = "https://";
    private const int MaxLength = 2048;

    // In the authority: no user information, no port, no query, no fragment, no escape, no backslash. In the path: the same, and the slash is the separator.
    private static readonly SearchValues<char> NotInAuthority = SearchValues.Create("@:?#%\\");
    private static readonly SearchValues<char> NotInPath = SearchValues.Create("?#%\\");

    /// <summary>Gets the certificate as <c>https://{host}/certificates/{name}</c>, with <c>/{version}</c> when there is one. Every part has been validated.</summary>
    public string CertificateUri => HttpsPrefix + Host + "/certificates/" + Name + (Version is null ? string.Empty : "/" + Version);

    /// <summary>
    /// Reads a <c>keyVaultSecretId</c> strictly: <c>https</c>, no port, no user information, no query, no fragment, no escaped or backslash character and only ASCII; a host that is a vault host of
    /// the environment; and the path <c>/secrets/{name}</c> or <c>/secrets/{name}/{version}</c>, with a name that has the shape of a certificate name (and is not <c>issuers</c> or <c>contacts</c>) and a
    /// version of 32 hexadecimal digits. Anything else is not read. No host is contacted here.
    /// </summary>
    /// <param name="text">The secret ID.</param>
    /// <param name="environment">The configured environment, which the host must belong to.</param>
    /// <param name="reference">The reference, when the method returns <see langword="true"/>.</param>
    /// <returns><see langword="true"/> when the text is a secret ID of a vault of the environment.</returns>
    public static bool TryParse(string? text, ResolvedEnvironment environment, out KeyVaultCertificateReference reference)
    {
        ArgumentNullException.ThrowIfNull(environment);

        reference = default;
        if (text is not { Length: > 0 and <= MaxLength }
            || !VaultNames.IsAscii(text)
            || !text.StartsWith(HttpsPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var rest = text.AsSpan(HttpsPrefix.Length);
        var slash = rest.IndexOf('/');
        if (slash <= 0 || rest[..slash].IndexOfAny(NotInAuthority) >= 0 || rest[slash..].IndexOfAny(NotInPath) >= 0)
        {
            return false;
        }

        if (!Uri.TryCreate(HttpsPrefix + rest[..slash].ToString() + "/", UriKind.Absolute, out var vaultUri)
            || !VaultNames.TryParseVaultUri(vaultUri, environment, out var host))
        {
            return false;
        }

        var segments = rest[slash..].ToString().Split('/');

        // "", secrets, {name}[, {version}]
        if (segments.Length is not (3 or 4)
            || segments[0].Length != 0
            || !string.Equals(segments[1], SecretsSegment, StringComparison.Ordinal)
            || !VaultNames.IsValidCertificateName(segments[2])
            || segments[2].Equals("issuers", StringComparison.OrdinalIgnoreCase)
            || segments[2].Equals("contacts", StringComparison.OrdinalIgnoreCase)
            || (segments.Length == 4 && !VaultNames.IsValidCertificateVersion(segments[3])))
        {
            return false;
        }

        reference = new KeyVaultCertificateReference(host, segments[2], segments.Length == 4 ? segments[3] : null);
        return true;
    }
}

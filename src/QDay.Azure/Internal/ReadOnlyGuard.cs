// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Text;

using Azure.Core;

namespace QDay.Azure.Internal;

/// <summary>
/// The read-only guard: the safety property of the product. <see cref="Check(Request)"/> throws <see cref="ReadOnlyGuardException"/>
/// unless the request is on a short allowlist of reads (listing and reading Key Vault certificates, listing and reading Key Vault keys, listing subscriptions and tenants, and
/// posting a Resource Graph query). It is default-deny: anything the rules below do not name is refused.
/// <para>
/// What it protects against: QDay's own mistakes, behaviour of the SDK clients that nobody expected (for example a client that would read a private
/// key from <c>/secrets</c> after it read a certificate), and answers of a hostile or broken service (a paging link to another host, a redirect, a
/// challenge, a malformed body). What it does not do: it is not a sandbox for the host's own code. A transport, an <c>HttpClient</c> or a pipeline policy that
/// the host supplies, and the <c>ConfigureClientOptions</c> callback, run with the trust of the host, which holds the credential anyway. In particular a
/// host policy can keep a request and change it while it is being sent, after the guard has checked it, and a host thread can rewrite the client options at
/// the very moment a client is built from them. The guard checks each request that QDay's pipeline hands to the transport, and nothing more.
/// </para>
/// <para>
/// A guard belongs to one client and allows one host only. <see cref="ForResourceManager"/> allows the Resource Manager host of the environment and its
/// routes; <see cref="ForCertificateVault"/> allows exactly one vault host and the certificate routes, and <see cref="ForKeyVault"/> allows exactly one vault host and the
/// key routes (the two route sets share no path); <see cref="DenyAll"/> refuses every request. A client can
/// therefore not be led to another host, not even to another vault of the same environment, for example by a paging link in a response.
/// </para>
/// <para>
/// The rules apply to the URI the pipeline is about to put on the wire. In every case: scheme <c>https</c>, port 443, no user information, no
/// fragment, only ASCII characters in the URI as it was written, and a host that is exactly the host the guard was built for.
/// <see cref="Uri"/> lower-cases the host when it parses it, so a host written in upper case is the same host; the guard compares
/// <see cref="Uri.IdnHost"/> ordinally with the allowed host (which is in lower case), so a Unicode look-alike, a punycode label or a trailing dot
/// never matches. The path is compared ordinally with the patterns of the route. The query is split on <c>&amp;</c>; a part without <c>=</c>,
/// an empty or unlisted or repeated name is refused, <c>api-version</c> is required, and the values of <c>api-version</c>, <c>includePending</c>,
/// <c>maxresults</c> and <c>$skiptoken</c> must have the shapes spelled out below (a <c>$skiptoken</c> is limited to ASCII letters, digits and a few
/// safe punctuation characters, written plainly or as a percent escape of one of them). The headers <c>X-HTTP-Method</c>,
/// <c>X-HTTP-Method-Override</c>, <c>X-Method-Override</c> and <c>Host</c> are refused in any casing: a service that honoured a method override
/// would turn a GET into something else, and an explicit <c>Host</c> header would address another virtual host than the one that was checked.
/// So are the headers that some front ends read to select another target than the URI names: <c>X-Original-URL</c>, <c>X-Rewrite-URL</c>,
/// <c>X-Forwarded-Host</c>, <c>X-Original-Host</c>, <c>X-Host</c> and <c>Forwarded</c>. The header rule is a list of refused names, not an allowlist,
/// because an allowlist would refuse the tracing headers the SDK adds. A request with a body is refused unless it is the one POST on the allowlist, the
/// Resource Graph query: none of the reads has a body, and the SDK clients never send one with a GET.
/// </para>
/// <para>
/// The guard fails closed, and a refusal is always a <see cref="ReadOnlyGuardException"/>. When examining a request throws anything, the request is refused with a
/// message that says it could not be examined, never with another exception that a caller could take for a bad answer of the service. <see cref="GuardedTransport"/>
/// does the same for a request whose method or URI cannot even be read.
/// </para>
/// <para>
/// The message of a refusal names the method, the scheme, the host and the rule that failed. It names the path only for an <c>https</c> URI, and never the query string,
/// the user information or a header value.
/// </para>
/// <para>
/// The guard covers the resource clients (Resource Manager, and Key Vault for certificates and for keys). Credentials acquire tokens through their own channels,
/// which are not QDay's requests and are not seen here; which scope a client may ask the credential for is checked by <see cref="AudienceCheckedCredential"/>.
/// </para>
/// </summary>
internal sealed class ReadOnlyGuard
{
    private const int MaxMessagePartLength = 200;
    private const int MaxApiVersionLength = 40;
    private const int MaxResultsDigits = 4;
    private const int MaxSkipTokenLength = 4096;

    private static readonly string[] MethodOverrideHeaders = ["X-HTTP-Method", "X-HTTP-Method-Override", "X-Method-Override"];
    private static readonly string[] TargetSelectingHeaders = ["X-Original-URL", "X-Rewrite-URL", "X-Forwarded-Host", "X-Original-Host", "X-Host", "Forwarded"];

    private static readonly string[] ApiVersionOnly = ["api-version"];
    private static readonly string[] ApiVersionAndToken = ["api-version", "$skiptoken"];
    private static readonly string[] CertificateListQuery = ["api-version", "includePending", "maxresults", "$skiptoken"];
    private static readonly string[] CertificateVersionsQuery = ["api-version", "maxresults", "$skiptoken"];
    private static readonly string[] KeyListQuery = ["api-version", "maxresults", "$skiptoken"];

    private readonly GuardKind _kind;
    private readonly string _allowedHost;

    private ReadOnlyGuard(GuardKind kind, string allowedHost)
    {
        _kind = kind;
        _allowedHost = allowedHost;
    }

    private enum GuardKind
    {
        ResourceManager,
        CertificateVault,
        KeyVault,
        DenyAll,
    }

    /// <summary>Creates the guard of a Resource Manager client: it allows only the Resource Manager host of the environment, with the Resource Manager routes. A vault host is refused.</summary>
    /// <param name="environment">The environment whose Resource Manager host is allowed.</param>
    /// <returns>The guard.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="environment"/> is <see langword="null"/>.</exception>
    public static ReadOnlyGuard ForResourceManager(ResolvedEnvironment environment)
    {
        ArgumentNullException.ThrowIfNull(environment);
        return new ReadOnlyGuard(GuardKind.ResourceManager, environment.ResourceManagerHost);
    }

    /// <summary>Creates the guard of the certificate client of one vault: it allows only exactly that host, with the certificate routes. The Resource Manager host, every other vault and every key route are refused.</summary>
    /// <param name="environment">The environment the vault host must belong to.</param>
    /// <param name="vaultHost">The host of the vault, as <see cref="Uri.IdnHost"/> gives it.</param>
    /// <returns>The guard.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="environment"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="vaultHost"/> is not a vault host of the environment.</exception>
    public static ReadOnlyGuard ForCertificateVault(ResolvedEnvironment environment, string vaultHost) =>
        ForVault(GuardKind.CertificateVault, environment, vaultHost);

    /// <summary>Creates the guard of the key client of one vault: it allows only exactly that host, with the key routes. The Resource Manager host, every other vault and every certificate route are refused.</summary>
    /// <param name="environment">The environment the vault host must belong to.</param>
    /// <param name="vaultHost">The host of the vault, as <see cref="Uri.IdnHost"/> gives it.</param>
    /// <returns>The guard.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="environment"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="vaultHost"/> is not a vault host of the environment.</exception>
    public static ReadOnlyGuard ForKeyVault(ResolvedEnvironment environment, string vaultHost) =>
        ForVault(GuardKind.KeyVault, environment, vaultHost);

    private static ReadOnlyGuard ForVault(GuardKind kind, ResolvedEnvironment environment, string vaultHost)
    {
        ArgumentNullException.ThrowIfNull(environment);
        if (!VaultNames.IsVaultHost(vaultHost, environment))
        {
            throw new ArgumentException("The host is not a Key Vault host of the environment.", nameof(vaultHost));
        }

        return new ReadOnlyGuard(kind, vaultHost);
    }

    /// <summary>Creates a guard that refuses every request. A client whose options sit under it can build its pipeline but can send nothing.</summary>
    /// <param name="environment">The environment. It is only checked to be set.</param>
    /// <returns>The guard.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="environment"/> is <see langword="null"/>.</exception>
    public static ReadOnlyGuard DenyAll(ResolvedEnvironment environment)
    {
        ArgumentNullException.ThrowIfNull(environment);
        return new ReadOnlyGuard(GuardKind.DenyAll, string.Empty);
    }

    /// <summary>
    /// Throws unless the request is on the allowlist. Reading the method and the URI of a request that is not a normal SDK request can throw something else;
    /// <see cref="GuardedTransport"/> turns that into a refusal, so a caller that is not behind it must do the same.
    /// </summary>
    /// <param name="request">The request that is about to be sent.</param>
    /// <exception cref="ReadOnlyGuardException">The request is not on the allowlist, its URI could not be built, or its headers could not be examined.</exception>
    public void Check(Request request)
    {
        ArgumentNullException.ThrowIfNull(request);

        var method = request.Method.Method;
        Uri uri;
        try
        {
            uri = request.Uri.ToUri();
        }
        catch (Exception ex) when (ex is UriFormatException or InvalidOperationException or ArgumentException)
        {
            // The inner exception is left out on purpose: its message can carry the query string.
            throw new ReadOnlyGuardException($"The read-only guard refused a {Printable(method)} request: its URI could not be built.");
        }

        Check(method, uri, request.Headers.Select(static header => header.Name), request.Content is not null);
    }

    /// <summary>
    /// Throws unless a request with this method, URI and header names is on the allowlist. A refusal is always a <see cref="ReadOnlyGuardException"/>, whatever
    /// goes wrong: when examining the request throws anything else (for example a header list that cannot be enumerated), the request is refused with a fixed
    /// message that says it could not be examined, and the original exception, whose message can carry the URI, is dropped.
    /// </summary>
    /// <param name="method">The HTTP method, compared ordinally.</param>
    /// <param name="uri">The URI that goes on the wire.</param>
    /// <param name="headerNames">The names of the headers the request carries.</param>
    /// <param name="hasBody">Whether the request carries a body. Only the one POST on the allowlist, the Resource Graph query, may carry one.</param>
    /// <exception cref="ArgumentNullException"><paramref name="uri"/> or <paramref name="headerNames"/> is <see langword="null"/>.</exception>
    /// <exception cref="ReadOnlyGuardException">The request is not on the allowlist, or it could not be examined.</exception>
    public void Check(string? method, Uri uri, IEnumerable<string> headerNames, bool hasBody = false)
    {
        ArgumentNullException.ThrowIfNull(uri);
        ArgumentNullException.ThrowIfNull(headerNames);

        string? violation;
        try
        {
            violation = FindViolation(method, uri, headerNames, hasBody);
        }
        catch (Exception ex) when (ex is not ReadOnlyGuardException)
        {
            // Fail closed, and say so as a refusal: it must stop the scan, and it must not be taken for an answer that cannot be read.
            // The inner exception is left out on purpose: its message can carry the URI.
            throw new ReadOnlyGuardException($"The read-only guard refused a {Printable(method)} request: it could not be examined.");
        }

        if (violation is not null)
        {
            throw new ReadOnlyGuardException(Describe(method, uri, violation));
        }
    }

    // Builds the message of a refusal and cannot throw. It reads Host, never IdnHost: IdnHost throws for a host that is not a valid international name,
    // and Printable turns every character that is not printable ASCII into a question mark. If anything still goes wrong the text has no target in it.
    // The path is named only for an https URI. System.Uri treats the ? as part of the path for a scheme that has no query (ftp, for example), so the
    // AbsolutePath of such a URI can hold the query string, and the message must never hold that.
    private static string Describe(string? method, Uri uri, string violation)
    {
        try
        {
            // Never the query, the user information or a header value: only what identifies the target and the rule that failed.
            if (!uri.IsAbsoluteUri)
            {
                return $"The read-only guard refused a {Printable(method)} request: {violation}.";
            }

            if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal))
            {
                return $"The read-only guard refused {Printable(method)} {Printable(uri.Scheme)}://{Printable(uri.Host)}: {violation}.";
            }

            return $"The read-only guard refused {Printable(method)} {Printable(uri.Scheme)}://{Printable(uri.Host)}{Printable(uri.AbsolutePath)}: {violation}.";
        }
        catch (Exception)
        {
            return $"The read-only guard refused a {Printable(method)} request: {violation}.";
        }
    }

    private static string Printable(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        var builder = new StringBuilder(Math.Min(value.Length, MaxMessagePartLength));
        foreach (var c in value.AsSpan(0, Math.Min(value.Length, MaxMessagePartLength)))
        {
            builder.Append(c is >= ' ' and <= '~' ? c : '?');
        }

        return builder.ToString();
    }

    private string? FindViolation(string? method, Uri uri, IEnumerable<string> headerNames, bool hasBody)
    {
        if (_kind == GuardKind.DenyAll)
        {
            return "this client is not allowed to send any request";
        }

        if (!uri.IsAbsoluteUri)
        {
            return "the URI is not absolute";
        }

        if (!VaultNames.IsAscii(uri.OriginalString))
        {
            return "the URI contains a character that is not ASCII";
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal))
        {
            return "the scheme must be https";
        }

        if (uri.Port != 443)
        {
            return "the port must be 443";
        }

        if (uri.UserInfo.Length != 0)
        {
            return "the URI must not carry user information";
        }

        if (uri.Fragment.Length != 0)
        {
            return "the URI must not carry a fragment";
        }

        // System.Uri has lower-cased the host. It is compared ordinally with the one host this guard was built for.
        if (!string.Equals(uri.IdnHost, _allowedHost, StringComparison.Ordinal))
        {
            return _kind == GuardKind.ResourceManager
                ? "the host is not the Resource Manager host this client was built for"
                : "the host is not the Key Vault this client was built for";
        }

        // Each kind has its own routes, and a kind that is not named here has none.
        var route = _kind switch
        {
            GuardKind.ResourceManager => FindResourceManagerRoute(uri.AbsolutePath),
            GuardKind.CertificateVault => FindCertificateRoute(uri.AbsolutePath),
            GuardKind.KeyVault => FindKeyRoute(uri.AbsolutePath),
            _ => null,
        };
        if (route is null)
        {
            return "the path is not on the allowlist for this host";
        }

        if (!string.Equals(method, route.Method, StringComparison.Ordinal))
        {
            return $"the method is not allowed on this path (only {route.Method})";
        }

        // Every read on the allowlist is a GET, and none of them has a body. The one POST, the Resource Graph query, is the only request that carries one.
        if (hasBody && !string.Equals(route.Method, "POST", StringComparison.Ordinal))
        {
            return "a request on this path must not carry a body";
        }

        foreach (var name in headerNames)
        {
            if (string.Equals(name, "Host", StringComparison.OrdinalIgnoreCase))
            {
                return "the request carries a Host header";
            }

            if (MethodOverrideHeaders.Any(forbidden => string.Equals(forbidden, name, StringComparison.OrdinalIgnoreCase)))
            {
                return "the request carries a method-override header";
            }

            if (TargetSelectingHeaders.Any(forbidden => string.Equals(forbidden, name, StringComparison.OrdinalIgnoreCase)))
            {
                return "the request carries a header that could select another target";
            }
        }

        return CheckQuery(uri.Query, route.QueryNames);
    }

    private static Route? FindResourceManagerRoute(string path)
    {
        const string Subscriptions = "/subscriptions";

        if (string.Equals(path, Subscriptions, StringComparison.Ordinal))
        {
            return new Route("GET", ApiVersionAndToken);
        }

        if (path.StartsWith(Subscriptions + "/", StringComparison.Ordinal) && GuidText.HasGuidShape(path.AsSpan(Subscriptions.Length + 1)))
        {
            return new Route("GET", ApiVersionOnly);
        }

        if (string.Equals(path, "/tenants", StringComparison.Ordinal))
        {
            return new Route("GET", ApiVersionAndToken);
        }

        if (string.Equals(path, "/providers/Microsoft.ResourceGraph/resources", StringComparison.Ordinal))
        {
            return new Route("POST", ApiVersionOnly);
        }

        return null;
    }

    // The routes of a key client, and only what the SDK sends. Both forms were captured from KeyClient (Azure.Security.KeyVault.Keys 4.11.0): GetPropertiesOfKeysAsync asks for
    // /keys/ (with a slash), and the paging links that the service gives are /keys (without one); GetKeyAsync(name) without a version asks for /keys/{name}/ (an empty version after
    // the slash). A key with a version, its versions, its rotation policy and every operation under a key are not on the list.
    private static Route? FindKeyRoute(string path)
    {
        const string Keys = "/keys";

        if (string.Equals(path, Keys, StringComparison.Ordinal) || string.Equals(path, Keys + "/", StringComparison.Ordinal))
        {
            return new Route("GET", KeyListQuery);
        }

        if (!path.StartsWith(Keys + "/", StringComparison.Ordinal) || !path.EndsWith('/'))
        {
            return null;
        }

        // The name sits between the two slashes and holds no slash itself, so nothing can follow it.
        return VaultNames.IsValidCertificateName(path.AsSpan(Keys.Length + 1, path.Length - Keys.Length - 2)) ? new Route("GET", ApiVersionOnly) : null;
    }

    private static Route? FindCertificateRoute(string path)
    {
        const string Certificates = "/certificates";

        if (string.Equals(path, Certificates, StringComparison.Ordinal))
        {
            return new Route("GET", CertificateListQuery);
        }

        if (!path.StartsWith(Certificates + "/", StringComparison.Ordinal))
        {
            return null;
        }

        var rest = path.AsSpan(Certificates.Length + 1);
        var slash = rest.IndexOf('/');
        var name = slash < 0 ? rest : rest[..slash];
        if (!IsCertificateName(name))
        {
            return null;
        }

        if (slash < 0)
        {
            return new Route("GET", ApiVersionOnly);
        }

        var last = rest[(slash + 1)..];
        if (last.SequenceEqual("versions"))
        {
            return new Route("GET", CertificateVersionsQuery);
        }

        return VaultNames.IsValidCertificateVersion(last) ? new Route("GET", ApiVersionOnly) : null;
    }

    // The shape comes from the one shared implementation. These two names are other resources of the vault, not certificates.
    private static bool IsCertificateName(ReadOnlySpan<char> name) =>
        VaultNames.IsValidCertificateName(name)
        && !name.Equals("issuers", StringComparison.OrdinalIgnoreCase)
        && !name.Equals("contacts", StringComparison.OrdinalIgnoreCase);

    private static string? CheckQuery(string query, string[] allowedNames)
    {
        var text = query.StartsWith('?') ? query[1..] : query;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (text.Length > 0)
        {
            foreach (var part in text.Split('&'))
            {
                var equals = part.IndexOf('=', StringComparison.Ordinal);
                if (equals < 0)
                {
                    return "a query parameter has no value";
                }

                var name = Uri.UnescapeDataString(part[..equals]);
                if (name.Length == 0)
                {
                    return "a query parameter has no name";
                }

                if (!allowedNames.Contains(name, StringComparer.OrdinalIgnoreCase))
                {
                    return "a query parameter is not allowed on this path";
                }

                if (!seen.Add(name))
                {
                    return "a query parameter is repeated";
                }

                var value = part.AsSpan(equals + 1);
                if (!IsValidQueryValue(name, value))
                {
                    return "a query parameter has a value that is not allowed";
                }
            }
        }

        return seen.Contains("api-version") ? null : "the api-version query parameter is missing";
    }

    private static bool IsValidQueryValue(string name, ReadOnlySpan<char> value)
    {
        if (string.Equals(name, "api-version", StringComparison.OrdinalIgnoreCase))
        {
            if (value.Length is 0 or > MaxApiVersionLength)
            {
                return false;
            }

            foreach (var c in value)
            {
                if (!char.IsAsciiLetterOrDigit(c) && c is not ('.' or '-'))
                {
                    return false;
                }
            }

            return true;
        }

        if (string.Equals(name, "includePending", StringComparison.OrdinalIgnoreCase))
        {
            return value.SequenceEqual("true") || value.SequenceEqual("false");
        }

        if (string.Equals(name, "maxresults", StringComparison.OrdinalIgnoreCase))
        {
            if (value.Length is 0 or > MaxResultsDigits)
            {
                return false;
            }

            foreach (var c in value)
            {
                if (!char.IsAsciiDigit(c))
                {
                    return false;
                }
            }

            return true;
        }

        // The only other name that can get here is $skiptoken.
        return IsValidSkipToken(value);
    }

    // 1 to 4096 characters. Each is an ASCII letter or digit, one of - _ . ~ + / =, or a percent escape %XX that decodes to one of those.
    // Anything else (& ; : a space, a control character, a lone % or an escaped % or &) could change what the service reads as the query.
    private static bool IsValidSkipToken(ReadOnlySpan<char> value)
    {
        if (value.Length is 0 or > MaxSkipTokenLength)
        {
            return false;
        }

        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            if (c != '%')
            {
                if (!IsSkipTokenCharacter(c))
                {
                    return false;
                }

                continue;
            }

            if (i + 2 >= value.Length || !char.IsAsciiHexDigit(value[i + 1]) || !char.IsAsciiHexDigit(value[i + 2]))
            {
                return false;
            }

            var decoded = (char)((Uri.FromHex(value[i + 1]) << 4) | Uri.FromHex(value[i + 2]));
            if (!IsSkipTokenCharacter(decoded))
            {
                return false;
            }

            i += 2;
        }

        return true;
    }

    private static bool IsSkipTokenCharacter(char c) => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' or '~' or '+' or '/' or '=';

    private sealed record Route(string Method, string[] QueryNames);
}

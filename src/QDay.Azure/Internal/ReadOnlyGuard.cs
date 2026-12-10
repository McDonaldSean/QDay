// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Text;

using Azure.Core;

namespace QDay.Azure.Internal;

/// <summary>
/// The read-only guard: the safety property of the product. <see cref="Check(Request)"/> throws <see cref="ReadOnlyGuardException"/>
/// unless the request is on a short allowlist of reads (listing and reading Key Vault certificates, listing subscriptions and tenants, and
/// posting a Resource Graph query). It is default-deny: anything the rules below do not name is refused, whatever the code above it asked for.
/// <para>
/// The rules apply to the URI the pipeline is about to put on the wire. In every case: scheme <c>https</c>, port 443, no user information, no
/// fragment, only ASCII characters, and a host that is exactly the Resource Manager host of the cloud or a vault host of the cloud
/// (<c>{name}.{suffix}</c>, compared on <see cref="Uri.IdnHost"/> without any case folding). The path is compared ordinally with the patterns of
/// the route. The query is split on <c>&amp;</c>; a part without <c>=</c>, an empty or unlisted or repeated name is refused, and
/// <c>api-version</c> is required. The headers <c>X-HTTP-Method</c>, <c>X-HTTP-Method-Override</c> and <c>X-Method-Override</c> are refused in
/// any casing, because a service that honoured one would turn a GET into something else.
/// </para>
/// <para>
/// The guard covers the two resource clients (Resource Manager and Key Vault). Credentials acquire tokens through their own channels,
/// which are not QDay's requests and are not seen here.
/// </para>
/// </summary>
internal sealed class ReadOnlyGuard
{
    private const int MaxMessagePartLength = 200;
    private const int MaxApiVersionLength = 40;
    private const int MaxResultsDigits = 4;
    private const int MaxSkipTokenLength = 4096;
    private const int MaxCertificateNameLength = 127;
    private const int VersionLength = 32;

    private static readonly string[] MethodOverrideHeaders = ["X-HTTP-Method", "X-HTTP-Method-Override", "X-Method-Override"];

    private static readonly string[] ApiVersionOnly = ["api-version"];
    private static readonly string[] ApiVersionAndToken = ["api-version", "$skiptoken"];
    private static readonly string[] CertificateListQuery = ["api-version", "includePending", "maxresults", "$skiptoken"];
    private static readonly string[] CertificateVersionsQuery = ["api-version", "maxresults", "$skiptoken"];

    private readonly AzureCloud _cloud;
    private readonly string _resourceManagerHost;

    /// <summary>Initializes a new instance of the <see cref="ReadOnlyGuard"/> class for one cloud.</summary>
    /// <param name="cloud">The cloud whose hosts are allowed.</param>
    public ReadOnlyGuard(AzureCloud cloud)
    {
        _resourceManagerHost = AzureEndpoints.GetResourceManagerHost(cloud);
        _cloud = cloud;
    }

    /// <summary>Throws unless the request is on the allowlist.</summary>
    /// <param name="request">The request that is about to be sent.</param>
    /// <exception cref="ReadOnlyGuardException">The request is not on the allowlist.</exception>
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

        Check(method, uri, request.Headers.Select(static header => header.Name));
    }

    /// <summary>Throws unless a request with this method, URI and header names is on the allowlist.</summary>
    /// <param name="method">The HTTP method, compared ordinally.</param>
    /// <param name="uri">The URI that goes on the wire.</param>
    /// <param name="headerNames">The names of the headers the request carries.</param>
    /// <exception cref="ReadOnlyGuardException">The request is not on the allowlist.</exception>
    public void Check(string? method, Uri uri, IEnumerable<string> headerNames)
    {
        ArgumentNullException.ThrowIfNull(uri);
        ArgumentNullException.ThrowIfNull(headerNames);

        var violation = FindViolation(method, uri, headerNames);
        if (violation is not null)
        {
            throw new ReadOnlyGuardException(Describe(method, uri, violation));
        }
    }

    private static string Describe(string? method, Uri uri, string violation)
    {
        // Never the query, the user information or a header value: only what identifies the target and the rule that failed.
        if (!uri.IsAbsoluteUri)
        {
            return $"The read-only guard refused a {Printable(method)} request: {violation}.";
        }

        return $"The read-only guard refused {Printable(method)} {Printable(uri.Scheme)}://{Printable(uri.IdnHost)}{Printable(uri.AbsolutePath)}: {violation}.";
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

    private string? FindViolation(string? method, Uri uri, IEnumerable<string> headerNames)
    {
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

        var host = uri.IdnHost;
        Route? route;
        if (string.Equals(host, _resourceManagerHost, StringComparison.Ordinal))
        {
            route = FindResourceManagerRoute(uri.AbsolutePath);
        }
        else if (VaultNames.IsVaultHost(host, _cloud))
        {
            route = FindVaultRoute(uri.AbsolutePath);
        }
        else
        {
            return "the host is neither the Resource Manager host nor a Key Vault host of the cloud";
        }

        if (route is null)
        {
            return "the path is not on the allowlist for this host";
        }

        if (!string.Equals(method, route.Method, StringComparison.Ordinal))
        {
            return $"the method is not allowed on this path (only {route.Method})";
        }

        foreach (var name in headerNames)
        {
            if (MethodOverrideHeaders.Any(forbidden => string.Equals(forbidden, name, StringComparison.OrdinalIgnoreCase)))
            {
                return "the request carries a method-override header";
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

    private static Route? FindVaultRoute(string path)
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

        return IsVersion(last) ? new Route("GET", ApiVersionOnly) : null;
    }

    private static bool IsCertificateName(ReadOnlySpan<char> name)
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

        // These are other resources of the vault, not certificates.
        return !name.Equals("issuers", StringComparison.OrdinalIgnoreCase) && !name.Equals("contacts", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsVersion(ReadOnlySpan<char> value)
    {
        if (value.Length != VersionLength)
        {
            return false;
        }

        foreach (var c in value)
        {
            if (!char.IsAsciiHexDigit(c))
            {
                return false;
            }
        }

        return true;
    }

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

        // $skiptoken: opaque, 1 to 4096 characters.
        return value.Length is > 0 and <= MaxSkipTokenLength;
    }

    private sealed record Route(string Method, string[] QueryNames);
}

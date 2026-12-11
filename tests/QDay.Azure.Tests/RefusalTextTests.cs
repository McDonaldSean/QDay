// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>
/// Section 20.5 and 20.7.5: the text of a refusal names the path only for an <c>https</c> URI. <see cref="Uri"/> treats <c>?</c> as part of the path for a scheme
/// that has no query (<c>ftp</c> for one), so the path of such a URI can hold the query string, and the message of a refusal must never hold the query.
/// </summary>
public class RefusalTextTests
{
    private const string Marker = "MARKER";
    private const string Host = "kv-qday-main.vault.azure.net";

    // new Uri accepts all four schemes with this host and query, so no case is skipped.
    private static readonly string[] Schemes = ["ftp", "http", "file", "gopher"];

    public static TheoryData<string, string> KindsAndSchemes()
    {
        var data = new TheoryData<string, string>();
        foreach (var kind in new[] { "resource-manager", "vault", "deny-all" })
        {
            foreach (var scheme in Schemes)
            {
                data.Add(kind, scheme);
            }
        }

        return data;
    }

    private static ReadOnlyGuard GuardOf(string kind) => kind switch
    {
        "resource-manager" => ReadOnlyGuard.ForResourceManager(ResolvedEnvironment.Public),
        "vault" => TestGuards.MainVault(ResolvedEnvironment.Public),
        _ => ReadOnlyGuard.DenyAll(ResolvedEnvironment.Public),
    };

    [Theory]
    [MemberData(nameof(KindsAndSchemes))]
    public void The_refusal_of_a_uri_that_is_not_https_names_the_scheme_and_host_and_holds_no_path_and_no_query(string kind, string scheme)
    {
        var uri = new Uri($"{scheme}://{Host}/certificates?api-version=1&secret={Marker}");

        var exception = Assert.Throws<ReadOnlyGuardException>(() => GuardOf(kind).Check("GET", uri, []));

        Assert.DoesNotContain(Marker, exception.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("certificates", exception.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("api-version", exception.Message, StringComparison.Ordinal);
        Assert.StartsWith($"The read-only guard refused GET {scheme}://{Host}: ", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void The_refusal_of_an_ftp_uri_by_the_vault_guard_is_exactly_this_text()
    {
        var uri = new Uri($"ftp://{Host}/certificates?api-version=1&secret={Marker}");

        var exception = Assert.Throws<ReadOnlyGuardException>(() => GuardOf("vault").Check("GET", uri, []));

        Assert.Equal("The read-only guard refused GET ftp://kv-qday-main.vault.azure.net: the scheme must be https.", exception.Message);
    }

    // The text names the host and never the authority: a port that the URI carries is not in it (the survivor O3).
    [Fact]
    public void The_refusal_of_an_ftp_uri_with_a_port_names_the_host_and_not_the_port()
    {
        var uri = new Uri($"ftp://{Host}:2121/certificates?api-version=1&secret={Marker}");

        var exception = Assert.Throws<ReadOnlyGuardException>(() => GuardOf("vault").Check("GET", uri, []));

        Assert.Equal("The read-only guard refused GET ftp://kv-qday-main.vault.azure.net: the scheme must be https.", exception.Message);
    }

    // An https URI keeps its path in the message. ReadOnlyGuardTests.The_message_names_the_method_scheme_host_and_path_and_the_rule says the same for a refused method.
    [Theory]
    [InlineData("resource-manager", "https://management.azure.com/secrets")]
    [InlineData("vault", "https://" + Host + "/secrets")]
    [InlineData("deny-all", "https://" + Host + "/secrets")]
    public void The_refusal_of_an_https_uri_still_names_the_path_and_never_the_query(string kind, string url)
    {
        var uri = new Uri(url + "?api-version=1&secret=" + Marker);

        var exception = Assert.Throws<ReadOnlyGuardException>(() => GuardOf(kind).Check("GET", uri, []));

        Assert.Contains("/secrets", exception.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(Marker, exception.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("api-version", exception.Message, StringComparison.Ordinal);
    }
}

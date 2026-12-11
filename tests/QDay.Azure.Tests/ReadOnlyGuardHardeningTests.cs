// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Text.Json;

using Azure.Core;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>The tests of the hardening round: one guard per client, the Host header, the skip token, and the cases of the review.</summary>
public class ReadOnlyGuardHardeningTests
{
    private const string MainHost = "kv-qday-main.vault.azure.net";
    private const string Vault = "https://" + MainHost;
    private const string VaultVersion = "api-version=2026-04-01";
    private const string ArmVersion = "api-version=2022-12-01";
    private const string Subscription = "11111111-1111-1111-1111-111111111111";
    private const string Version32 = "0123456789abcdef0123456789abcdef";

    public static TheoryData<string> FixtureNames => ReadOnlyGuardTests.FixtureNames;

    // Every route of both hosts, with the one method it allows: the guard of its host allows exactly this.
    public static TheoryData<string, string, string> Routes() => new()
    {
        { "rm", "GET", $"https://management.azure.com/subscriptions?{ArmVersion}" },
        { "rm", "GET", $"https://management.azure.com/subscriptions/{Subscription}?{ArmVersion}" },
        { "rm", "GET", $"https://management.azure.com/tenants?{ArmVersion}" },
        { "rm", "POST", $"https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01" },
        { "vault", "GET", $"{Vault}/certificates?{VaultVersion}" },
        { "vault", "GET", $"{Vault}/certificates/x?{VaultVersion}" },
        { "vault", "GET", $"{Vault}/certificates/x/versions?{VaultVersion}" },
        { "vault", "GET", $"{Vault}/certificates/x/{Version32}?{VaultVersion}" },
    };

    // kind, method, url: every method but the allowed one, on every route.
    public static TheoryData<string, string, string> OtherMethodsOnEveryRoute()
    {
        var data = new TheoryData<string, string, string>();
        string[] methods = ["GET", "POST", "HEAD", "OPTIONS", "TRACE", "CONNECT", "PATCH", "PUT", "DELETE"];
        foreach (var (kind, allowed, url) in Routes().Select(row => row.Data))
        {
            foreach (var method in methods.Where(method => method != allowed))
            {
                data.Add(kind, method, url);
            }
        }

        return data;
    }

    // method, url: cases that the review of the guard listed as missing. Each must be refused by the guard of its host.
    public static TheoryData<string, string> ReviewRefused() => new()
    {
        { "GET", $"https://management.azure.com./subscriptions?{ArmVersion}" },
        { "GET", $"{Vault}/certificates/%2e%2e/secrets/x?{VaultVersion}" },
        { "GET", $"{Vault}/certificates/%2E%2E/secrets/x?{VaultVersion}" },
        { "GET", $"{Vault}/certificates/%252e%252e?{VaultVersion}" },
        { "GET", $"{Vault}/certificates/%252e%252e/secrets/x?{VaultVersion}" },
        { "GET", $"{Vault}/certificates/x%2e%2e?{VaultVersion}" },
        { "GET", $"{Vault}/certificates/x%5Cy?{VaultVersion}" },
        { "GET", $"{Vault}/certificates/x\\y?{VaultVersion}" },
        { "GET", $"{Vault}/certificates/x\\..\\..\\secrets\\y?{VaultVersion}" },
        { "GET", $"{Vault}/certificates\\x/..\\..\\secrets/y?{VaultVersion}" },
        { "GET", $"{Vault}/certificates/x%0A?{VaultVersion}" },
        { "GET", $"{Vault}/certificates/x%0a?{VaultVersion}" },
        { "GET", $"{Vault}/certificates/x%0D%0A?{VaultVersion}" },
        { "GET", $"https://management.azure.com/subscriptions/{Subscription}%0A?{ArmVersion}" },
        { "GET", $"https://management.azure.com/subscriptions/{Subscription}%0a?{ArmVersion}" },
        { "GET", $"{Vault}/certificates/x/versions/?{VaultVersion}" },
        { "Get", $"{Vault}/certificates?{VaultVersion}" },
        { "Post", "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01" },
    };

    public static TheoryData<string, string> UpperCaseHostAllowed() => new()
    {
        { "GET", $"https://KV-QDAY-MAIN.VAULT.AZURE.NET/certificates?{VaultVersion}" },
        { "GET", $"https://Kv-Qday-Main.Vault.Azure.Net/certificates/x?{VaultVersion}" },
        { "GET", $"https://MANAGEMENT.AZURE.COM/subscriptions?{ArmVersion}" },
        { "POST", "https://Management.Azure.Com/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01" },
    };

    public static TheoryData<string> AllowedSkipTokens() => new()
    {
        "abc",
        "ABCxyz0189",
        "a-b_c.d~e+f/g=h",
        "abc%3D%3D",
        "%2B",
        "%2F",
        "%3D",
        "%2b",
        "%2f",
        "%3d",
        "%41",
        "%7e",
        "%2D%5F%2E",
        "abc%2Bdef%2Fghi%3D",
        "fixture-skiptoken-kv-1",
        new string('a', 4096),
        string.Concat(Enumerable.Repeat("%2B", 1365)),
    };

    public static TheoryData<string> RefusedSkipTokens() => new()
    {
        "%26",
        "%3B",
        "%3A",
        "%25",
        "%20",
        "%0A",
        "%0a",
        "%0D",
        "%00",
        "%22",
        "%27",
        "%3C",
        "%3E",
        "%23",
        "%3F",
        "%2C",
        "%40",
        "%5C",
        "%7F",
        "%80",
        "%C3%A9",
        "%",
        "a%",
        "a%2",
        "%2",
        "%G1",
        "%1G",
        "%%2B",
        "abc%zz",
        ":",
        ";",
        "a:b",
        "a;b",
        "a b",
        " ",
        "a,b",
        "a'b",
        "a\"b",
        "a<b",
        "a>b",
        "a@b",
        "a!b",
        "a*b",
        "a(b)",
        "a|b",
        "a\\b",
        "a\tb",
        "a\nb",
        "a\u0001b",
        "a\u007fb",
        new string('a', 4097),
        string.Concat(Enumerable.Repeat("%2B", 1366)),
    };

    private static ReadOnlyGuard GuardOf(string kind) =>
        kind == "rm" ? ReadOnlyGuard.ForResourceManager(ResolvedEnvironment.Public) : ReadOnlyGuard.ForCertificateVault(ResolvedEnvironment.Public, MainHost);

    private static ReadOnlyGuard OtherGuardOf(string kind) =>
        kind == "rm" ? ReadOnlyGuard.ForCertificateVault(ResolvedEnvironment.Public, MainHost) : ReadOnlyGuard.ForResourceManager(ResolvedEnvironment.Public);

    private static void AssertRefused(ReadOnlyGuard guard, string method, string url, params string[] headers)
    {
        var exception = Record.Exception(() => guard.Check(method, new Uri(url), headers));
        if (exception is null)
        {
            Assert.Fail($"The guard did not refuse {method} {url}.");
        }

        Assert.IsType<ReadOnlyGuardException>(exception);
    }

    // 1. One guard per client.

    [Fact]
    public void The_resource_manager_guard_refuses_a_vault()
    {
        var guard = ReadOnlyGuard.ForResourceManager(ResolvedEnvironment.Public);

        var exception = Assert.Throws<ReadOnlyGuardException>(() => guard.Check("GET", new Uri($"{Vault}/certificates?{VaultVersion}"), []));

        Assert.Contains("Resource Manager host this client was built for", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("rm", TestEnvironments.Public)]
    [InlineData("rm", TestEnvironments.UsGovernment)]
    [InlineData("rm", TestEnvironments.China)]
    [InlineData("vault", TestEnvironments.Public)]
    [InlineData("vault", TestEnvironments.UsGovernment)]
    [InlineData("vault", TestEnvironments.China)]
    public void A_guard_refuses_the_resource_manager_host_of_another_environment_and_a_vault_host_of_another_environment(string kind, string environment)
    {
        var resolved = TestEnvironments.Resolved(environment);
        var guard = kind == "rm"
            ? ReadOnlyGuard.ForResourceManager(resolved)
            : ReadOnlyGuard.ForCertificateVault(resolved, "kv-qday-main." + resolved.VaultSuffix);

        foreach (var other in TestEnvironments.BuiltInNames.Where(other => other != environment).Select(TestEnvironments.Resolved))
        {
            var armHost = other.ResourceManagerHost;
            var vaultHost = "kv-qday-main." + other.VaultSuffix;
            AssertRefused(guard, "GET", $"https://{armHost}/subscriptions?{ArmVersion}");
            AssertRefused(guard, "GET", $"https://{vaultHost}/certificates?{VaultVersion}");
        }
    }

    [Theory]
    [MemberData(nameof(Routes))]
    public void The_guard_of_a_host_allows_the_routes_of_that_host_and_the_other_guard_refuses_them(string kind, string method, string url)
    {
        var uri = new Uri(url);

        GuardOf(kind).Check(method, uri, []);
        GuardOf(kind).Check(TestRequests.Create(method, url));

        AssertRefused(OtherGuardOf(kind), method, url);
        Assert.Throws<ReadOnlyGuardException>(() => OtherGuardOf(kind).Check(TestRequests.Create(method, url)));
    }

    [Theory]
    [InlineData("kv-qday-rbac.vault.azure.net")]
    [InlineData("kv-qday-mai.vault.azure.net")]
    [InlineData("kv-qday-main2.vault.azure.net")]
    [InlineData("a-kv-qday-main.vault.azure.net")]
    public void A_vault_guard_refuses_another_vault_of_the_same_cloud(string otherHost)
    {
        var guard = ReadOnlyGuard.ForCertificateVault(ResolvedEnvironment.Public, MainHost);

        var exception = Assert.Throws<ReadOnlyGuardException>(() => guard.Check("GET", new Uri($"https://{otherHost}/certificates?{VaultVersion}"), []));

        guard.Check("GET", new Uri($"{Vault}/certificates?{VaultVersion}"), []);
        Assert.Contains("Key Vault this client was built for", exception.Message, StringComparison.Ordinal);
        Assert.Contains(otherHost, exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(FixtureNames))]
    public void DenyAll_refuses_the_request_of_every_fixture(string fixtureName)
    {
        var (method, url) = TestRequests.OfFixture(fixtureName);
        var uri = new Uri(url);

        // The guard that belongs to the host and the client allows it ...
        TestGuards.For(ResolvedEnvironment.Public, uri, TestGuards.ClientOf(fixtureName)).Check(method, uri, []);

        // ... and DenyAll refuses it.
        var denyAll = ReadOnlyGuard.DenyAll(ResolvedEnvironment.Public);
        var exception = Assert.Throws<ReadOnlyGuardException>(() => denyAll.Check(method, uri, []));
        Assert.Throws<ReadOnlyGuardException>(() => denyAll.Check(TestRequests.Create(method, url)));
        Assert.Contains("not allowed to send any request", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("GET", "not a url at all")]
    [InlineData("DELETE", "https://evil.example/")]
    public void DenyAll_refuses_what_any_guard_refuses_too(string method, string url)
    {
        var denyAll = ReadOnlyGuard.DenyAll(ResolvedEnvironment.Public);

        Assert.Throws<ReadOnlyGuardException>(() => denyAll.Check(method, new Uri(url, UriKind.RelativeOrAbsolute), []));
    }

    [Theory]
    [InlineData("management.azure.com")]
    [InlineData("evil.example")]
    [InlineData("vault.azure.net")]
    [InlineData("kv-qday-main.vault.usgovcloudapi.net")]
    [InlineData("kv-qday-main.vault.azure.cn")]
    [InlineData("KV-QDAY-MAIN.vault.azure.net")]
    [InlineData("kv-qday-main.vault.azure.net.")]
    [InlineData("a.kv-qday-main.vault.azure.net")]
    [InlineData("kv--main.vault.azure.net")]
    [InlineData("")]
    public void ForVault_refuses_a_host_that_is_not_a_vault_host_of_the_environment(string host)
    {
        Assert.Throws<ArgumentException>(() => ReadOnlyGuard.ForCertificateVault(ResolvedEnvironment.Public, host));
    }

    [Fact]
    public void ForVault_accepts_a_vault_host_of_each_environment_only_under_that_environment()
    {
        _ = ReadOnlyGuard.ForCertificateVault(ResolvedEnvironment.UsGovernment, "kv-qday-main.vault.usgovcloudapi.net");
        _ = ReadOnlyGuard.ForCertificateVault(ResolvedEnvironment.China, "kv-qday-main.vault.azure.cn");

        Assert.Throws<ArgumentException>(() => ReadOnlyGuard.ForCertificateVault(ResolvedEnvironment.Public, "kv-qday-main.vault.usgovcloudapi.net"));
        Assert.Throws<ArgumentException>(() => ReadOnlyGuard.ForCertificateVault(ResolvedEnvironment.China, MainHost));
    }

    [Fact]
    public void Every_factory_refuses_an_environment_that_is_not_there()
    {
        Assert.Throws<ArgumentNullException>(() => ReadOnlyGuard.ForResourceManager(null!));
        Assert.Throws<ArgumentNullException>(() => ReadOnlyGuard.ForCertificateVault(null!, MainHost));
        Assert.Throws<ArgumentNullException>(() => ReadOnlyGuard.DenyAll(null!));
    }

    // 2. The Host header.

    [Theory]
    [InlineData("rm", "Host")]
    [InlineData("rm", "host")]
    [InlineData("rm", "HOST")]
    [InlineData("rm", "hOsT")]
    [InlineData("vault", "Host")]
    [InlineData("vault", "host")]
    [InlineData("vault", "HOST")]
    [InlineData("vault", "hOsT")]
    public void A_Host_header_in_any_casing_is_refused_by_both_guards(string kind, string header)
    {
        var url = kind == "rm" ? $"https://management.azure.com/subscriptions?{ArmVersion}" : $"{Vault}/certificates?{VaultVersion}";
        var guard = GuardOf(kind);

        // The request is allowed without the header.
        guard.Check("GET", new Uri(url), []);

        var exception = Assert.Throws<ReadOnlyGuardException>(() => guard.Check("GET", new Uri(url), [header]));
        Assert.Contains("Host header", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("rm")]
    [InlineData("vault")]
    public void A_Host_header_is_refused_also_when_its_value_is_the_host_of_the_URI_and_the_value_is_not_in_the_message(string kind)
    {
        var url = kind == "rm" ? $"https://management.azure.com/subscriptions?{ArmVersion}" : $"{Vault}/certificates?{VaultVersion}";
        var request = TestRequests.Create("GET", url);
        request.Headers.Add("Host", new Uri(url).IdnHost);

        var exception = Assert.Throws<ReadOnlyGuardException>(() => GuardOf(kind).Check(request));

        Assert.Contains("Host header", exception.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("Host: ", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("rm", "Hostname")]
    [InlineData("rm", "X-Hosted")]
    [InlineData("vault", "Hos")]
    [InlineData("vault", "X-Forwarded-Hosts")]
    public void A_header_with_a_similar_name_is_not_a_Host_header(string kind, string header)
    {
        var url = kind == "rm" ? $"https://management.azure.com/subscriptions?{ArmVersion}" : $"{Vault}/certificates?{VaultVersion}";

        GuardOf(kind).Check("GET", new Uri(url), [header]);
    }

    // 3. The skip token.

    [Theory]
    [MemberData(nameof(AllowedSkipTokens))]
    public void A_skip_token_of_safe_characters_is_allowed(string token)
    {
        GuardOf("vault").Check("GET", new Uri($"{Vault}/certificates?{VaultVersion}&$skiptoken={token}"), []);
        GuardOf("vault").Check("GET", new Uri($"{Vault}/certificates/x/versions?{VaultVersion}&$skiptoken={token}"), []);
        GuardOf("rm").Check("GET", new Uri($"https://management.azure.com/subscriptions?{ArmVersion}&$skiptoken={token}"), []);
        GuardOf("rm").Check("GET", new Uri($"https://management.azure.com/tenants?{ArmVersion}&%24skiptoken={token}"), []);
    }

    [Theory]
    [MemberData(nameof(RefusedSkipTokens))]
    public void A_skip_token_with_any_other_character_is_refused(string token)
    {
        var vaultUrl = $"{Vault}/certificates?{VaultVersion}&$skiptoken={token}";
        var versionsUrl = $"{Vault}/certificates/x/versions?{VaultVersion}&$skiptoken={token}";
        var subscriptionsUrl = $"https://management.azure.com/subscriptions?{ArmVersion}&$skiptoken={token}";
        var tenantsUrl = $"https://management.azure.com/tenants?{ArmVersion}&$skiptoken={token}";

        AssertRefused(GuardOf("vault"), "GET", vaultUrl);
        AssertRefused(GuardOf("vault"), "GET", versionsUrl);
        AssertRefused(GuardOf("rm"), "GET", subscriptionsUrl);
        AssertRefused(GuardOf("rm"), "GET", tenantsUrl);

        // The same value written first in the query.
        AssertRefused(GuardOf("vault"), "GET", $"{Vault}/certificates?$skiptoken={token}&{VaultVersion}");
    }

    [Fact]
    public void Every_skip_token_of_the_fixtures_is_allowed()
    {
        var examined = new List<string>();
        foreach (var (name, text) in AzureFixtures.All())
        {
            using var document = JsonDocument.Parse(text);
            var request = document.RootElement.GetProperty("request");
            var urls = new List<(string Method, string Url)> { (request.GetProperty("method").GetString()!, request.GetProperty("url").GetString()!) };
            CollectNextLinks(document.RootElement, urls);

            foreach (var (method, url) in urls)
            {
                var uri = new Uri(TestRequests.AsSent(url));
                var guard = TestGuards.For(ResolvedEnvironment.Public, uri, TestGuards.ClientOf(name));
                if (uri.Query.Contains("skiptoken", StringComparison.OrdinalIgnoreCase))
                {
                    examined.Add(name + ": " + url);
                }

                // The request of the fixture, and every paging link in its response (the SDK sends those as GET).
                guard.Check(method, uri, []);
            }
        }

        Assert.True(examined.Count >= 4, "Only " + examined.Count.ToString(CultureInfo.InvariantCulture) + " fixture URLs carry a skip token.");
        Assert.Contains(examined, entry => entry.Contains("fixture-skiptoken-kv-1", StringComparison.Ordinal));
        Assert.Contains(examined, entry => entry.Contains("fixture-skiptoken-kv-2", StringComparison.Ordinal));
    }

    private static void CollectNextLinks(JsonElement element, List<(string Method, string Url)> urls)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var property in element.EnumerateObject())
                {
                    if (property.NameEquals("nextLink") && property.Value.ValueKind == JsonValueKind.String)
                    {
                        urls.Add(("GET", property.Value.GetString()!));
                    }
                    else
                    {
                        CollectNextLinks(property.Value, urls);
                    }
                }

                break;
            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                {
                    CollectNextLinks(item, urls);
                }

                break;
        }
    }

    // 4. The cases of the review.

    [Theory]
    [MemberData(nameof(OtherMethodsOnEveryRoute))]
    public void Every_method_but_the_allowed_one_is_refused_on_every_route(string kind, string method, string url)
    {
        AssertRefused(GuardOf(kind), method, url);
        Assert.Throws<ReadOnlyGuardException>(() => GuardOf(kind).Check(TestRequests.Create(method, url)));
    }

    [Theory]
    [MemberData(nameof(ReviewRefused))]
    public void The_cases_of_the_review_are_refused(string method, string url)
    {
        // The framework may rewrite a string before the guard sees it (a backslash becomes a slash, dot segments collapse); the form that remains
        // is what goes on the wire, and that form must be refused.
        var uri = new Uri(url);

        foreach (var guard in TestGuards.ForRefusal(ResolvedEnvironment.Public, uri))
        {
            AssertRefusedWithRequest(guard, method, uri);
        }
    }

    [Theory]
    [InlineData("%E2%84%AAv-qday-main.vault.azure.net")]
    [InlineData("k%76-qday-main.vault.azure.net")]
    [InlineData("%6Bv-qday-main.vault.azure.net")]
    [InlineData("kv-qday-main%2Evault.azure.net")]
    [InlineData("management.azure.com%2Eevil.example")]
    [InlineData("Kv-qday-main.vault.azure.net")]
    public void A_percent_encoded_or_look_alike_host_is_refused_whether_or_not_the_framework_can_build_it(string host)
    {
        foreach (var path in new[] { "/certificates", "/subscriptions" })
        {
            var request = TestRequests.Create("GET", $"{Vault}/certificates?{VaultVersion}");
            request.Uri.Host = host;
            request.Uri.Path = path;

            // The string does not parse as a URI at all, or it parses to something that is refused; in neither case does it get through.
            if (Uri.TryCreate("https://" + host + path + "?" + VaultVersion, UriKind.Absolute, out var parsed))
            {
                foreach (var guard in TestGuards.ForRefusal(ResolvedEnvironment.Public, parsed))
                {
                    Assert.Throws<ReadOnlyGuardException>(() => guard.Check("GET", parsed, []));
                }
            }

            Assert.Throws<ReadOnlyGuardException>(() => TestGuards.MainVault(ResolvedEnvironment.Public).Check(request));
            Assert.Throws<ReadOnlyGuardException>(() => ReadOnlyGuard.ForResourceManager(ResolvedEnvironment.Public).Check(request));
        }
    }

    private static void AssertRefusedWithRequest(ReadOnlyGuard guard, string method, Uri uri)
    {
        Assert.Throws<ReadOnlyGuardException>(() => guard.Check(method, uri, []));
        var request = TestRequests.Create(method, uri.OriginalString);
        if (request.Method.Method == method)
        {
            Assert.Throws<ReadOnlyGuardException>(() => guard.Check(request));
        }
    }

    [Theory]
    [MemberData(nameof(UpperCaseHostAllowed))]
    public void A_host_written_in_upper_case_is_allowed_because_Uri_lower_cases_it(string method, string url)
    {
        var uri = new Uri(url);

        Assert.Equal(uri.IdnHost, uri.IdnHost.ToLowerInvariant());
        TestGuards.For(ResolvedEnvironment.Public, uri).Check(method, uri, []);
        TestGuards.For(ResolvedEnvironment.Public, uri).Check(TestRequests.Create(method, url));
    }

    public static TheoryData<string> AllUrls()
    {
        var data = new TheoryData<string>();
        foreach (var row in ReadOnlyGuardTests.Refused())
        {
            data.Add(row.Data.Item2);
        }

        foreach (var row in ReadOnlyGuardTests.OtherAllowed())
        {
            data.Add(row.Data.Item2);
        }

        foreach (var row in ReviewRefused())
        {
            data.Add(row.Data.Item2);
        }

        foreach (var row in UpperCaseHostAllowed())
        {
            data.Add(row.Data.Item2);
        }

        foreach (var (name, _) in AzureFixtures.All())
        {
            data.Add(TestRequests.OfFixture(name).Url);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(AllUrls))]
    public void The_path_and_query_the_guard_looks_at_are_the_ones_that_go_on_the_wire(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            return;
        }

        Assert.Equal(uri.PathAndQuery, uri.AbsolutePath + uri.Query);

        // What a request carries to the transport is the same URI: the guard reads request.Uri.ToUri() and the transport sends that.
        var request = TestRequests.Create("GET", url);
        var onTheWire = request.Uri.ToUri();
        Assert.Equal(onTheWire.PathAndQuery, onTheWire.AbsolutePath + onTheWire.Query);
    }
}

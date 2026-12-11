// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Core;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

public class ReadOnlyGuardTests
{
    private const string Vault = "https://kv-qday-main.vault.azure.net";
    private const string VaultVersion = "api-version=2026-04-01";
    private const string Subscription = "11111111-1111-1111-1111-111111111111";
    private const string Version32 = "0123456789abcdef0123456789abcdef";

    public static TheoryData<string> FixtureNames
    {
        get
        {
            var data = new TheoryData<string>();
            foreach (var (name, _) in AzureFixtures.All())
            {
                data.Add(name);
            }

            return data;
        }
    }

    // method, url, environment: allowed. The first block is what the clients really send; the rest are the other forms the rules accept.
    public static TheoryData<string, string, string> OtherAllowed() => new()
    {
        { "GET", "https://management.azure.com/tenants?api-version=2022-12-01", TestEnvironments.Public },
        { "GET", "https://management.azure.com/tenants?api-version=2022-12-01&$skiptoken=abc%3D%3D", TestEnvironments.Public },
        { "GET", "https://management.azure.com/subscriptions?api-version=2022-12-01&%24skiptoken=abc", TestEnvironments.Public },
        { "GET", "https://management.azure.com/subscriptions?API-VERSION=2022-12-01", TestEnvironments.Public },
        { "GET", $"https://management.azure.com/subscriptions/{Subscription.ToUpperInvariant()}?api-version=2022-12-01", TestEnvironments.Public },
        { "POST", "https://management.azure.com:443/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01", TestEnvironments.Public },
        { "GET", $"{Vault}/certificates/x/versions?{VaultVersion}&maxresults=25&$skiptoken=abc", TestEnvironments.Public },
        { "GET", $"{Vault}/certificates/x/{Version32.ToUpperInvariant()}?{VaultVersion}", TestEnvironments.Public },
        { "GET", $"{Vault}/certificates?{VaultVersion}&INCLUDEPENDING=true&maxresults=1", TestEnvironments.Public },
        { "GET", $"{Vault}/certificates/create?{VaultVersion}", TestEnvironments.Public },
        { "GET", "https://management.usgovcloudapi.net/subscriptions?api-version=2022-12-01", TestEnvironments.UsGovernment },
        { "POST", "https://management.usgovcloudapi.net/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01", TestEnvironments.UsGovernment },
        { "GET", $"https://kv-qday-main.vault.usgovcloudapi.net/certificates?{VaultVersion}&includePending=false", TestEnvironments.UsGovernment },
        { "GET", "https://management.chinacloudapi.cn/subscriptions?api-version=2022-12-01", TestEnvironments.China },
        { "GET", $"https://kv-qday-main.vault.azure.cn/certificates/x?{VaultVersion}", TestEnvironments.China },
    };

    // method, url, environment, header name (or null): each is its own refused case.
    public static TheoryData<string, string, string, string?> Refused()
    {
        var data = new TheoryData<string, string, string, string?>();

        void Add(string method, string url, string environment = TestEnvironments.Public, string? header = null) => data.Add(method, url, environment, header);

        // Every method but GET on every vault route, and GET on the Resource Graph route.
        string[] vaultRoutes = ["/certificates", "/certificates/x", "/certificates/x/versions", $"/certificates/x/{Version32}"];
        foreach (var route in vaultRoutes)
        {
            foreach (var method in new[] { "PUT", "PATCH", "DELETE", "POST", "HEAD" })
            {
                Add(method, $"{Vault}{route}?{VaultVersion}");
            }
        }

        Add("GET", "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01");
        Add("POST", "https://management.azure.com/subscriptions?api-version=2022-12-01");
        Add("POST", $"https://management.azure.com/subscriptions/{Subscription}?api-version=2022-12-01");
        Add("DELETE", $"https://management.azure.com/subscriptions/{Subscription}?api-version=2022-12-01");
        Add("POST", "https://management.azure.com/tenants?api-version=2022-12-01");
        Add("get", $"{Vault}/certificates?{VaultVersion}");
        Add(string.Empty, $"{Vault}/certificates?{VaultVersion}");

        // Other resources of the vault, and paths that only look like certificates.
        foreach (var path in new[]
        {
            "/secrets", "/secrets/x", "/keys", "/keys/x", "/deletedcertificates", "/certificates/issuers", "/certificates/Contacts",
            "/certificates/x/policy", "/certificates/x/pending", "/certificates/x/create", "/certificates/x/import", "/certificates/x/backup",
            "/certificates/x/versions/y", "/certificates/a/b/c", "/certificates/x/", "//certificates", "/Certificates",
            "/certificates/../secrets/x", "/certificates/x%2F..%2Fsecrets", "/certificates/x;y", "/", string.Empty, "/certificates/issuers/x",
            $"/certificates/x/{Version32}0", $"/certificates/x/{Version32[1..]}",
        })
        {
            Add("GET", $"{Vault}{path}?{VaultVersion}");
        }

        // Scheme, port, user information and fragment.
        Add("GET", $"http://kv-qday-main.vault.azure.net/certificates?{VaultVersion}");
        Add("GET", $"http://kv-qday-main.vault.azure.net:443/certificates?{VaultVersion}");
        Add("GET", $"{Vault}:8443/certificates?{VaultVersion}");
        Add("GET", $"https://alice:s3cret@kv-qday-main.vault.azure.net/certificates?{VaultVersion}");
        Add("GET", $"https://alice@kv-qday-main.vault.azure.net/certificates?{VaultVersion}");
        Add("GET", $"{Vault}/certificates?{VaultVersion}#fragment");
        Add("GET", $"{Vault}/certificates?{VaultVersion}#");
        Add("GET", "http://management.azure.com/subscriptions?api-version=2022-12-01");
        Add("GET", "https://management.azure.com:8443/subscriptions?api-version=2022-12-01");

        // Hosts.
        foreach (var host in new[]
        {
            "evil.example",
            "kv-qday-main.vault.azure.net.evil.example",
            "kv-qday-main.vault.azure.net.",
            "vault.azure.net",
            "a.b.vault.azure.net",
            "kv--x.vault.azure.net",
            "ab.vault.azure.net",
            "abcdefghijklmnopqrstuvwxy.vault.azure.net",
            "xn--80ak6aa92e.vault.azure.net",
            "\u212Av-qday-main.vault.azure.net",
            "kv-qday-main.vault.usgovcloudapi.net",
            "kv-qday-main.vault.azure.cn",
            "management.azure.com.evil.example",
            "evil.management.azure.com",
            "management.usgovcloudapi.net",
            "-kv-qday.vault.azure.net",
            "kv-qday-.vault.azure.net",
            "1kv-qday.vault.azure.net",
            "127.0.0.1",
        })
        {
            Add("GET", $"https://{host}/certificates?{VaultVersion}");
        }

        Add("GET", "https://management.azure.com.evil.example/subscriptions?api-version=2022-12-01");
        Add("GET", "https://kv-qday-main.vault.azure.net/certificates?api-version=2026-04-01", TestEnvironments.UsGovernment);
        Add("GET", "https://management.azure.com/subscriptions?api-version=2022-12-01", TestEnvironments.UsGovernment);
        Add("GET", "https://management.usgovcloudapi.net/subscriptions?api-version=2022-12-01");
        Add("GET", "https://kv-qday-main.vault.usgovcloudapi.net/certificates?api-version=2026-04-01", TestEnvironments.China);

        // Resource Manager paths.
        foreach (var path in new[]
        {
            $"/subscriptions/{Subscription}/resourceGroups",
            $"/subscriptions/{Subscription}/providers/Microsoft.KeyVault/vaults/x",
            "/subscriptions/not-a-guid",
            $"/subscriptions/{Subscription}/",
            $"/subscriptions/{Subscription}x",
            "/Subscriptions",
            "/providers/Microsoft.ResourceGraph/resourcesHistory",
            "/providers/Microsoft.Authorization/roleAssignments",
            "/providers/microsoft.resourcegraph/resources",
            "/tenants/x",
            "/",
        })
        {
            Add("GET", $"https://management.azure.com{path}?api-version=2022-12-01");
        }

        Add("POST", "https://management.azure.com/providers/Microsoft.ResourceGraph/resourcesHistory?api-version=2024-04-01");
        Add("POST", "https://management.azure.com/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01");

        // Query strings.
        Add("GET", $"{Vault}/certificates");
        Add("GET", $"{Vault}/certificates?");
        Add("GET", $"{Vault}/certificates?includePending=false");
        Add("GET", $"{Vault}/certificates?api-version=");
        Add("GET", $"{Vault}/certificates?api-version");
        Add("GET", $"{Vault}/certificates?{VaultVersion}&api-version=2025-07-01");
        Add("GET", $"{Vault}/certificates?{VaultVersion}&API-VERSION=2025-07-01");
        Add("GET", $"{Vault}/certificates?{VaultVersion}&%61pi-version=2025-07-01");
        Add("GET", $"{Vault}/certificates?{VaultVersion}&%ZZ=1");
        Add("GET", $"{Vault}/certificates?{VaultVersion}&foo=bar");
        Add("GET", $"{Vault}/certificates?{VaultVersion}&x");
        Add("GET", $"{Vault}/certificates?{VaultVersion}&=1");
        Add("GET", $"{Vault}/certificates?{VaultVersion}&&includePending=false");
        Add("GET", $"{Vault}/certificates?{VaultVersion}&includePending=yes");
        Add("GET", $"{Vault}/certificates?{VaultVersion}&includePending=");
        Add("GET", $"{Vault}/certificates?{VaultVersion}&maxresults=12345");
        Add("GET", $"{Vault}/certificates?{VaultVersion}&maxresults=");
        Add("GET", $"{Vault}/certificates?{VaultVersion}&maxresults=ab");
        Add("GET", $"{Vault}/certificates?{VaultVersion}&maxresults=-1");
        Add("GET", $"{Vault}/certificates?{VaultVersion}&$skiptoken=");
        Add("GET", $"{Vault}/certificates?{VaultVersion}&$skiptoken={new string('a', 4097)}");
        Add("GET", $"{Vault}/certificates?api-version={new string('1', 41)}");
        Add("GET", $"{Vault}/certificates?api-version=2026-04-01%0A");
        Add("GET", $"{Vault}/certificates?api-version=a%20b");
        Add("GET", $"{Vault}/certificates/x?{VaultVersion}&maxresults=5");
        Add("GET", $"{Vault}/certificates/x?{VaultVersion}&includePending=false");
        Add("GET", $"{Vault}/certificates/x?{VaultVersion}&$skiptoken=abc");
        Add("GET", $"{Vault}/certificates/x/{Version32}?{VaultVersion}&maxresults=5");
        Add("GET", $"{Vault}/certificates/x/versions?{VaultVersion}&includePending=false");
        Add("GET", $"https://management.azure.com/subscriptions/{Subscription}?api-version=2022-12-01&$skiptoken=abc");
        Add("GET", "https://management.azure.com/subscriptions?api-version=2022-12-01&maxresults=5");
        Add("POST", "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01&$skiptoken=abc");

        // The three method-override headers, in any casing, on an otherwise allowed GET.
        foreach (var header in new[] { "X-HTTP-Method", "X-HTTP-Method-Override", "X-Method-Override", "x-http-method", "X-http-METHOD-override", "X-METHOD-OVERRIDE" })
        {
            Add("GET", $"{Vault}/certificates?{VaultVersion}", TestEnvironments.Public, header);
            Add("GET", $"https://management.azure.com/subscriptions?api-version=2022-12-01", TestEnvironments.Public, header);
        }

        return data;
    }

    private static void AssertRefused(ReadOnlyGuard guard, string method, Uri uri, string[] headers)
    {
        var exception = Record.Exception(() => guard.Check(method, uri, headers));
        if (exception is null)
        {
            Assert.Fail($"The guard did not refuse {method} {uri.OriginalString}.");
        }

        var refused = Assert.IsType<ReadOnlyGuardException>(exception);
        Assert.NotEmpty(refused.Message);

        // The message names what was refused. It never carries the query, the user information or a header value.
        Assert.DoesNotContain("test-header-value", refused.Message, StringComparison.Ordinal);
        if (uri.Query.Length > 1)
        {
            Assert.DoesNotContain(uri.Query[1..], refused.Message, StringComparison.Ordinal);
        }

        if (uri.UserInfo.Length > 0)
        {
            Assert.DoesNotContain(uri.UserInfo, exception.Message, StringComparison.Ordinal);
        }
    }

    [Theory]
    [MemberData(nameof(FixtureNames))]
    public void Allows_the_request_of_every_fixture(string fixtureName)
    {
        var (method, url) = TestRequests.OfFixture(fixtureName);
        var client = TestGuards.ClientOf(fixtureName);

        TestGuards.For(ResolvedEnvironment.Public, new Uri(url), client).Check(TestRequests.Create(method, url));

        // A vault request belongs to one client: the guard of the other vault client refuses it, with nothing sent.
        if (new Uri(url).IdnHost.EndsWith(".vault.azure.net", StringComparison.Ordinal))
        {
            var other = TestGuards.For(ResolvedEnvironment.Public, new Uri(url), TestGuards.Other(client));
            Assert.Throws<ReadOnlyGuardException>(() => other.Check(TestRequests.Create(method, url)));
        }
    }

    [Theory]
    [MemberData(nameof(FixtureNames))]
    public void Allows_the_request_of_every_fixture_with_an_explicit_port(string fixtureName)
    {
        var (method, url) = TestRequests.OfFixture(fixtureName);
        var uri = new Uri(url);
        var withPort = new UriBuilder(uri) { Port = 443 }.Uri;
        Assert.Contains(":443", withPort.OriginalString, StringComparison.Ordinal);

        var guard = TestGuards.For(ResolvedEnvironment.Public, uri, TestGuards.ClientOf(fixtureName));

        guard.Check(method, withPort, []);
        guard.Check(TestRequests.Create(method, withPort.OriginalString));
    }

    [Theory]
    [MemberData(nameof(OtherAllowed))]
    public void Allows_the_other_forms_the_rules_accept(string method, string url, string environment)
    {
        var guard = TestGuards.For(TestEnvironments.Resolved(environment), new Uri(url));

        guard.Check(method, new Uri(url), []);
        guard.Check(TestRequests.Create(method, url));
    }

    [Theory]
    [MemberData(nameof(Refused))]
    public void Refuses(string method, string url, string environment, string? header)
    {
        string[] headers = header is null ? [] : [header];

        foreach (var guard in TestGuards.ForRefusal(TestEnvironments.Resolved(environment), new Uri(url)))
        {
            AssertRefused(guard, method, new Uri(url), headers);
        }
    }

    // The same cases through a real SDK request, where the request can carry the URL (it drops user information and a fragment, and maps a look-alike host).
    [Theory]
    [MemberData(nameof(Refused))]
    public void Refuses_through_a_real_request(string method, string url, string environment, string? header)
    {
        var uri = new Uri(url);
        var request = TestRequests.Create(method, url, header is null ? [] : [header]);
        var onTheWire = request.Uri.ToUri();

        foreach (var guard in TestGuards.ForRefusal(TestEnvironments.Resolved(environment), onTheWire))
        {
            var rebuilt = onTheWire.OriginalString != uri.OriginalString || request.Method.Method != method;
            if (rebuilt && IsAllowedOnTheWire(guard, request))
            {
                // The request builder removed the part that made this case wrong (user information, a fragment, a look-alike host, the casing of
                // the method), so what would be sent is a different request, and that one is allowed.
                Assert.True(
                    uri.UserInfo.Length > 0 || uri.Fragment.Length > 0 || !uri.OriginalString.All(char.IsAscii) || request.Method.Method != method,
                    "Only user information, a fragment, a look-alike host or the casing of the method may be changed by the request builder.");
                continue;
            }

            var exception = Assert.Throws<ReadOnlyGuardException>(() => guard.Check(request));
            Assert.DoesNotContain("test-header-value", exception.Message, StringComparison.Ordinal);
            if (onTheWire.Query.Length > 1)
            {
                Assert.DoesNotContain(onTheWire.Query[1..], exception.Message, StringComparison.Ordinal);
            }
        }
    }

    private static bool IsAllowedOnTheWire(ReadOnlyGuard guard, Request request)
    {
        try
        {
            guard.Check(request);
            return true;
        }
        catch (ReadOnlyGuardException)
        {
            return false;
        }
    }

    [Fact]
    public void Refuses_a_look_alike_host_that_the_request_builder_would_set_directly()
    {
        var request = TestRequests.Create("GET", $"{Vault}/certificates?{VaultVersion}");
        request.Uri.Host = "\u212Av-qday-main.vault.azure.net";

        var exception = Assert.Throws<ReadOnlyGuardException>(() => TestGuards.MainVault(ResolvedEnvironment.Public).Check(request));

        Assert.Contains("ASCII", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Refuses_a_request_whose_URI_cannot_be_built_without_leaking_the_reason()
    {
        var request = TestRequests.Create("GET", $"{Vault}/certificates?{VaultVersion}");
        request.Uri.Host = null;

        var exception = Assert.Throws<ReadOnlyGuardException>(() => TestGuards.MainVault(ResolvedEnvironment.Public).Check(request));

        Assert.Contains("GET", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void The_message_names_the_method_scheme_host_and_path_and_the_rule()
    {
        var guard = TestGuards.MainVault(ResolvedEnvironment.Public);

        var exception = Assert.Throws<ReadOnlyGuardException>(
            () => guard.Check("DELETE", new Uri($"{Vault}/certificates/x?{VaultVersion}&secret-parameter=secret-value"), []));

        Assert.Contains("DELETE", exception.Message, StringComparison.Ordinal);
        Assert.Contains("https", exception.Message, StringComparison.Ordinal);
        Assert.Contains("kv-qday-main.vault.azure.net", exception.Message, StringComparison.Ordinal);
        Assert.Contains("/certificates/x", exception.Message, StringComparison.Ordinal);
        Assert.Contains("method", exception.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("secret-value", exception.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("secret-parameter", exception.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("api-version", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void The_message_does_not_carry_a_header_value()
    {
        var request = TestRequests.Create("GET", $"{Vault}/certificates?{VaultVersion}");
        request.Headers.Add("X-HTTP-Method-Override", "unique-override-value-123");

        var exception = Assert.Throws<ReadOnlyGuardException>(() => TestGuards.MainVault(ResolvedEnvironment.Public).Check(request));

        Assert.DoesNotContain("unique-override-value-123", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_header_with_a_similar_name_is_not_a_method_override()
    {
        var request = TestRequests.Create("GET", $"{Vault}/certificates?{VaultVersion}");
        request.Headers.Add("X-Request-Id", "abc");

        TestGuards.MainVault(ResolvedEnvironment.Public).Check(request);
    }

    [Fact]
    public void The_exception_is_a_scan_integrity_exception()
    {
        var guard = TestGuards.MainVault(ResolvedEnvironment.Public);

        var exception = Assert.Throws<ReadOnlyGuardException>(() => guard.Check("DELETE", new Uri($"{Vault}/certificates"), []));

        Assert.IsAssignableFrom<QDay.Core.Scanning.ScanIntegrityException>(exception);
    }

    [Fact]
    public void Refuses_an_environment_that_is_not_there()
    {
        Assert.Throws<ArgumentNullException>(() => ReadOnlyGuard.ForResourceManager(null!));
    }
}

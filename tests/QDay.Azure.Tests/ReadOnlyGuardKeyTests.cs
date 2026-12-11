// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>The routes of the key client: the guard of a vault for keys reads the list of keys and one key, and nothing else.</summary>
public class ReadOnlyGuardKeyTests
{
    private const string MainHost = "kv-qday-main.vault.azure.net";
    private const string Vault = "https://" + MainHost;
    private const string Version = "api-version=2026-04-01";
    private const string Version32 = "0123456789abcdef0123456789abcdef";

    private static ReadOnlyGuard KeyGuard() => ReadOnlyGuard.ForKeyVault(ResolvedEnvironment.Public, MainHost);

    private static ReadOnlyGuard CertificateGuard() => ReadOnlyGuard.ForCertificateVault(ResolvedEnvironment.Public, MainHost);

    private static void AssertRefused(ReadOnlyGuard guard, string method, string url, params string[] headers)
    {
        var exception = Record.Exception(() => guard.Check(method, new Uri(url), headers));
        if (exception is null)
        {
            Assert.Fail($"The guard did not refuse {method} {url}.");
        }

        Assert.IsType<ReadOnlyGuardException>(exception);
    }

    // A key that is named restore is a plain key name, and reading it is a GET like any other (the restore operation is a POST that the guard refuses).
    // The SDK asks for the first page of the list as /keys/ and the service answers with links to /keys; one key is asked for as /keys/{name}/ (an empty version).
    [Theory]
    [InlineData($"{Vault}/keys?{Version}")]
    [InlineData($"{Vault}/keys/?{Version}")]
    [InlineData($"{Vault}/keys?{Version}&maxresults=25")]
    [InlineData($"{Vault}/keys/?{Version}&maxresults=25")]
    [InlineData($"{Vault}/keys?{Version}&$skiptoken=fixture-skiptoken-kv-3&maxresults=3")]
    [InlineData($"{Vault}/keys?{Version}&$skiptoken=abc%3D%3D")]
    [InlineData($"{Vault}/keys/x/?{Version}")]
    [InlineData($"{Vault}/keys/restore/?{Version}")]
    [InlineData($"{Vault}/keys/key-rsa2048-wrap/?{Version}")]
    [InlineData($"{Vault}/keys/A-z-0/?{Version}")]
    [InlineData($"https://KV-QDAY-MAIN.VAULT.AZURE.NET/keys/x/?{Version}")]
    public void The_key_guard_allows_a_get_of_the_list_and_of_one_key(string url)
    {
        KeyGuard().Check("GET", new Uri(url), []);
        KeyGuard().Check(TestRequests.Create("GET", url));

        // The certificate client of the same vault never gets these routes.
        AssertRefused(CertificateGuard(), "GET", url);
    }

    [Theory]
    [InlineData("POST")]
    [InlineData("PUT")]
    [InlineData("PATCH")]
    [InlineData("DELETE")]
    [InlineData("HEAD")]
    [InlineData("OPTIONS")]
    [InlineData("TRACE")]
    [InlineData("CONNECT")]
    [InlineData("Get")]
    [InlineData("get")]
    [InlineData("")]
    public void The_key_guard_refuses_every_method_but_get_on_the_allowed_routes(string method)
    {
        AssertRefused(KeyGuard(), method, $"{Vault}/keys?{Version}");
        AssertRefused(KeyGuard(), method, $"{Vault}/keys/?{Version}");
        AssertRefused(KeyGuard(), method, $"{Vault}/keys/x/?{Version}");

        // A request object normalises the case of a standard method, so the check of the object is for the methods that are not a spelling of GET.
        if (!string.Equals(method, "get", StringComparison.OrdinalIgnoreCase) && method.Length > 0)
        {
            Assert.Throws<ReadOnlyGuardException>(() => KeyGuard().Check(TestRequests.Create(method, $"{Vault}/keys/x/?{Version}")));
        }
    }

    [Theory]
    [InlineData($"{Vault}/keys/x?{Version}")]
    [InlineData($"{Vault}/keys/x/{Version32}?{Version}")]
    [InlineData($"{Vault}/keys/x/{Version32}/?{Version}")]
    [InlineData($"{Vault}/keys/x/versions?{Version}")]
    [InlineData($"{Vault}/keys/x/versions/?{Version}")]
    [InlineData($"{Vault}/keys/x/rotationpolicy?{Version}")]
    [InlineData($"{Vault}/keys/x/{Version32}/encrypt?{Version}")]
    [InlineData($"{Vault}/keys/x/{Version32}/decrypt?{Version}")]
    [InlineData($"{Vault}/keys/x/{Version32}/sign?{Version}")]
    [InlineData($"{Vault}/keys/x/{Version32}/verify?{Version}")]
    [InlineData($"{Vault}/keys/x/{Version32}/wrapkey?{Version}")]
    [InlineData($"{Vault}/keys/x/{Version32}/unwrapkey?{Version}")]
    [InlineData($"{Vault}/keys/x/encrypt?{Version}")]
    [InlineData($"{Vault}/keys/x/release?{Version}")]
    [InlineData($"{Vault}/keys/x/backup?{Version}")]
    [InlineData($"{Vault}/keys/x/attestation?{Version}")]
    [InlineData($"{Vault}/keys/x/rotate?{Version}")]
    [InlineData($"{Vault}/keys/x/create?{Version}")]
    [InlineData($"{Vault}/keys/x/import?{Version}")]
    [InlineData($"{Vault}/keys/restore?{Version}")]
    [InlineData($"{Vault}/keys/getrandombytes?{Version}")]
    [InlineData($"{Vault}/keys//?{Version}")]
    [InlineData($"{Vault}/keys/ /?{Version}")]
    [InlineData($"{Vault}/keys/a.b/?{Version}")]
    [InlineData($"{Vault}/keys/a_b/?{Version}")]
    [InlineData($"{Vault}/keys/a%2Fb/?{Version}")]
    [InlineData($"{Vault}/keys/%2e%2e/?{Version}")]
    [InlineData($"{Vault}/keys/../secrets/x/?{Version}")]
    [InlineData($"{Vault}/keys/x%0A/?{Version}")]
    [InlineData($"{Vault}/keys/x\\y/?{Version}")]
    [InlineData($"{Vault}/KEYS/x/?{Version}")]
    [InlineData($"{Vault}/Keys?{Version}")]
    [InlineData($"{Vault}/keys//x/?{Version}")]
    [InlineData($"{Vault}/deletedkeys?{Version}")]
    [InlineData($"{Vault}/deletedkeys/x?{Version}")]
    [InlineData($"{Vault}/deletedkeys/x/recover?{Version}")]
    [InlineData($"{Vault}/secrets?{Version}")]
    [InlineData($"{Vault}/secrets/x?{Version}")]
    [InlineData($"{Vault}/certificates?{Version}")]
    [InlineData($"{Vault}/certificates/x?{Version}")]
    [InlineData($"{Vault}/storage?{Version}")]
    [InlineData($"{Vault}/?{Version}")]
    [InlineData($"{Vault}?{Version}")]
    public void The_key_guard_refuses_every_other_route(string url)
    {
        AssertRefused(KeyGuard(), "GET", url);
        Assert.Throws<ReadOnlyGuardException>(() => KeyGuard().Check(TestRequests.Create("GET", url)));
    }

    [Theory]
    [InlineData($"{Vault}/keys")]
    [InlineData($"{Vault}/keys?{Version}&{Version}")]
    [InlineData($"{Vault}/keys?{Version}&maxresults=1&maxresults=2")]
    [InlineData($"{Vault}/keys?{Version}&filter=x")]
    [InlineData($"{Vault}/keys?{Version}&includePending=true")]
    [InlineData($"{Vault}/keys?{Version}&$skiptoken=%26")]
    [InlineData($"{Vault}/keys?{Version}&$skiptoken=a%0Ab")]
    [InlineData($"{Vault}/keys/x/?{Version}&maxresults=3")]
    [InlineData($"{Vault}/keys/x/?{Version}&$skiptoken=abc")]
    [InlineData($"{Vault}/keys/x/?{Version}#fragment")]
    public void The_key_guard_refuses_a_query_that_is_not_the_one_of_the_route(string url)
    {
        AssertRefused(KeyGuard(), "GET", url);
    }

    [Theory]
    [InlineData("https://evil.example/keys?api-version=2026-04-01")]
    [InlineData("https://kv-qday-rbac.vault.azure.net/keys?api-version=2026-04-01")]
    [InlineData("https://kv-qday-main.vault.azure.cn/keys?api-version=2026-04-01")]
    [InlineData("https://kv-qday-main.vault.usgovcloudapi.net/keys/x/?api-version=2026-04-01")]
    [InlineData("https://management.azure.com/keys?api-version=2026-04-01")]
    [InlineData("https://kv-qday-main.vault.azure.net.evil.example/keys?api-version=2026-04-01")]
    [InlineData("https://kv-qday-main.vault.azure.net:8443/keys?api-version=2026-04-01")]
    [InlineData("http://kv-qday-main.vault.azure.net/keys?api-version=2026-04-01")]
    public void The_key_guard_refuses_another_host_port_or_scheme(string url)
    {
        AssertRefused(KeyGuard(), "GET", url);
    }

    [Fact]
    public void The_key_guard_refuses_what_the_service_must_not_be_asked_for_by_a_header_too()
    {
        // A request header that could redirect the request to another host or vault is refused on a key route as on any other.
        AssertRefused(KeyGuard(), "GET", $"{Vault}/keys/x/?{Version}", "X-HTTP-Method-Override");
        AssertRefused(KeyGuard(), "GET", $"{Vault}/keys?{Version}", "Host");
    }

    [Fact]
    public void The_certificate_guard_keeps_its_routes_and_refuses_the_list_of_keys()
    {
        CertificateGuard().Check("GET", new Uri($"{Vault}/certificates?{Version}"), []);
        CertificateGuard().Check("GET", new Uri($"{Vault}/certificates/x?{Version}"), []);
        CertificateGuard().Check("GET", new Uri($"{Vault}/certificates/x/versions?{Version}"), []);
        CertificateGuard().Check("GET", new Uri($"{Vault}/certificates/x/{Version32}?{Version}"), []);
        AssertRefused(CertificateGuard(), "GET", $"{Vault}/keys?{Version}");
        AssertRefused(CertificateGuard(), "GET", $"{Vault}/keys/x/?{Version}");
        AssertRefused(KeyGuard(), "GET", $"{Vault}/certificates?{Version}");
        AssertRefused(KeyGuard(), "GET", $"{Vault}/certificates/x?{Version}");
    }

    [Theory]
    [InlineData("kv-qday-rbac.vault.azure.net")]
    [InlineData("kv-qday-mai.vault.azure.net")]
    [InlineData("a-kv-qday-main.vault.azure.net")]
    public void A_key_guard_refuses_another_vault_of_the_same_cloud(string otherHost)
    {
        var exception = Assert.Throws<ReadOnlyGuardException>(() => KeyGuard().Check("GET", new Uri($"https://{otherHost}/keys?{Version}"), []));

        Assert.Contains("Key Vault this client was built for", exception.Message, StringComparison.Ordinal);
        Assert.Contains(otherHost, exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("kv-qday-main", "vault.azure.cn")]
    [InlineData("not a host", "vault.azure.net")]
    [InlineData("kv-qday-main.vault.evil.example", "vault.azure.net")]
    public void A_key_guard_is_only_built_for_a_vault_of_the_environment(string host, string unused)
    {
        _ = unused;
        Assert.Throws<ArgumentException>(() => ReadOnlyGuard.ForKeyVault(ResolvedEnvironment.Public, host));
    }

    [Fact]
    public void A_key_guard_for_every_built_in_environment_allows_its_own_vault_and_refuses_the_others()
    {
        foreach (var name in TestEnvironments.BuiltInNames)
        {
            var resolved = TestEnvironments.Resolved(name);
            var guard = ReadOnlyGuard.ForKeyVault(resolved, "kv-qday-main." + resolved.VaultSuffix);
            guard.Check("GET", new Uri($"https://kv-qday-main.{resolved.VaultSuffix}/keys?{Version}"), []);
            guard.Check("GET", new Uri($"https://kv-qday-main.{resolved.VaultSuffix}/keys/x/?{Version}"), []);

            foreach (var other in TestEnvironments.BuiltInNames.Where(other => other != name).Select(TestEnvironments.Resolved))
            {
                AssertRefused(guard, "GET", $"https://kv-qday-main.{other.VaultSuffix}/keys?{Version}");
            }
        }
    }
}

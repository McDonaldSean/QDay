// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using System.Text.RegularExpressions;

namespace QDay.Azure.Tests;

/// <summary>
/// Guards the rule that nothing from a real subscription is committed. Every identifier in a fixture must be one of the
/// fake values that eng/sandbox/ConvertTo-QDayFixtures.ps1 writes; tests/fixtures/azure/README.md lists them.
/// A failure names the fixture and the kind of value, never the value itself.
/// </summary>
public partial class FixtureSafetyTests
{
    private const string FakeAddress = "203.0.113.10";

    private const string FakeDomain = "qdayfixture.onmicrosoft.com";

    private const string OtherGuidPrefix = "00000000-0000-0000-0000-";

    private const string FakeVersionPrefix = "000000000000000000000000";

    private const string FakeTokenPrefix = "fixture-skiptoken-";

    private static readonly HashSet<string> FakeGuids = new(StringComparer.OrdinalIgnoreCase)
    {
        "11111111-1111-1111-1111-111111111111",
        "22222222-2222-2222-2222-222222222222",
        "33333333-3333-3333-3333-333333333333",
        "44444444-4444-4444-4444-444444444444",
    };

    private static readonly HashSet<string> AllowedHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "management.azure.com",
        "kv-qday-main.vault.azure.net",
        "kv-qday-rbac.vault.azure.net",
        "kv-qday-policy.vault.azure.net",
        "kv-qday-firewall.vault.azure.net",
        "kv-qday-private.vault.azure.net",
        "kv-qday-missing.vault.azure.net",
        "vault.azure.net",
        "login.microsoftonline.com",
        "sts.windows.net",
        "go.microsoft.com",
    };

    private static readonly HashSet<string> FakeResourceGroups = new(StringComparer.OrdinalIgnoreCase)
    {
        "rg-qday-main",
        "rg-qday-sandbox",
    };

    private static readonly HashSet<string> KeptHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Content-Type",
        "WWW-Authenticate",
        "Retry-After",
        "x-ms-user-quota-remaining",
        "x-ms-user-quota-resets-after",
    };

    [Fact]
    public void The_fixtures_are_found()
    {
        var names = AzureFixtures.All().Select(f => f.Name).ToArray();

        Assert.True(names.Length >= 50, $"Only {names.Length} fixtures were found in {AzureFixtures.Root}.");
        Assert.Contains("arm-subscriptions", names);
        Assert.Contains("graph-vaults-all", names);
        Assert.Contains("kv-main-list", names);
        Assert.Contains("kv-firewall-list", names);
    }

    [Fact]
    public void Every_guid_is_a_fake_one() =>
        AssertOnlyAllowed(
            "GUID",
            GuidPattern(),
            m => FakeGuids.Contains(m.Value) || m.Value.StartsWith(OtherGuidPrefix, StringComparison.Ordinal));

    [Fact]
    public void Every_ip_address_is_the_documentation_address()
    {
        AssertOnlyAllowed("IPv4 address", Ipv4Pattern(), m => m.Value == FakeAddress);
        AssertOnlyAllowed("IPv6 address", Ipv6Pattern(), _ => false);
    }

    [Fact]
    public void Every_host_is_a_public_endpoint_or_a_fake_vault() =>
        AssertOnlyAllowed("host name", HostPattern(), m => AllowedHosts.Contains(m.Groups[1].Value));

    [Fact]
    public void Every_resource_group_is_a_fake_one() =>
        AssertOnlyAllowed("resource group", ResourceGroupPattern(), m => FakeResourceGroups.Contains(m.Groups[1].Value));

    [Fact]
    public void Every_certificate_version_is_a_fake_one() =>
        AssertOnlyAllowed("version ID", VersionPattern(), m => m.Groups[1].Value.StartsWith(FakeVersionPrefix, StringComparison.Ordinal));

    [Fact]
    public void Every_paging_token_is_a_fake_one()
    {
        AssertOnlyAllowed("paging token in a URL", UrlSkipTokenPattern(), m => m.Groups[1].Value.StartsWith(FakeTokenPrefix, StringComparison.Ordinal));
        AssertOnlyAllowed("paging token in a body", BodySkipTokenPattern(), m => m.Groups[1].Value.StartsWith(FakeTokenPrefix, StringComparison.Ordinal));
    }

    [Fact]
    public void No_tenant_domain_mail_address_or_token_is_left()
    {
        AssertOnlyAllowed("tenant domain", TenantDomainPattern(), m => m.Value == FakeDomain);
        AssertOnlyAllowed("e-mail address", MailAddressPattern(), _ => false);
        AssertOnlyAllowed("token", TokenPattern(), _ => false);
    }

    [Fact]
    public void Only_the_allowed_headers_are_kept()
    {
        var offending = new List<string>();
        foreach (var (name, text) in AzureFixtures.All())
        {
            using var document = JsonDocument.Parse(text);
            var root = document.RootElement;

            if (root.GetProperty("request").TryGetProperty("headers", out _))
            {
                offending.Add($"{name}: request headers");
            }

            if (root.TryGetProperty("response", out var response) && response.TryGetProperty("headers", out var headers))
            {
                offending.AddRange(headers.EnumerateObject()
                    .Where(h => !KeptHeaders.Contains(h.Name))
                    .Select(h => $"{name}: response header {h.Name}"));
            }
        }

        Assert.Empty(offending);
    }

    // The checks above only mean something if the patterns can find what they look for.
    [Fact]
    public void The_patterns_find_what_they_guard_against()
    {
        Assert.Matches(GuidPattern(), "/subscriptions/00000000-0000-0000-0000-00000000000f/x");
        Assert.Matches(Ipv4Pattern(), "Client address: 198.51.100.7\r\n");
        Assert.DoesNotMatch(Ipv4Pattern(), "\"1.3.6.1.5.5.7.3.1\"");
        Assert.Matches(Ipv6Pattern(), "Client address: 2001:db8:0:0:0:0:0:1\r\n");
        Assert.DoesNotMatch(Ipv6Pattern(), "timestamp = 2026-12-10T05:04:12.6813334Z");
        Assert.Equal("contoso.vault.azure.net", HostPattern().Match("https://contoso.vault.azure.net:443/certificates").Groups[1].Value);
        Assert.Equal("prod-rg", ResourceGroupPattern().Match("/subscriptions/x/resourcegroups/prod-rg/providers/y").Groups[1].Value);
        Assert.Matches(VersionPattern(), "https://v.vault.azure.net/certificates/web/0123456789abcdef0123456789abcdef\"");
        Assert.Matches(UrlSkipTokenPattern(), "certificates?api-version=1&$skiptoken=eyJOZXh0&maxresults=5");
        Assert.Matches(BodySkipTokenPattern(), "\"$skipToken\": \"ew0KICAi\"");
        Assert.Matches(TenantDomainPattern(), "contoso.onmicrosoft.com");
        Assert.Matches(MailAddressPattern(), "upn=someone@contoso.example");
        Assert.Matches(TokenPattern(), "Bearer eyJ0eXAiOiJKV1Qi.eyJhdWQiOiJodHRwczov.c2lnbmF0dXJl");
    }

    private static void AssertOnlyAllowed(string kind, Regex pattern, Func<Match, bool> isAllowed)
    {
        var offending = new List<string>();
        foreach (var (name, text) in AzureFixtures.All())
        {
            var count = pattern.Matches(text).Count(m => !isAllowed(m));
            if (count > 0)
            {
                offending.Add($"{name}: {count} {kind} value(s) that are not fixture values");
            }
        }

        Assert.Empty(offending);
    }

    [GeneratedRegex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")]
    private static partial Regex GuidPattern();

    [GeneratedRegex(@"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")]
    private static partial Regex Ipv4Pattern();

    [GeneratedRegex("(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){4,7}[0-9A-Fa-f]{1,4}(?![0-9A-Fa-f:])")]
    private static partial Regex Ipv6Pattern();

    [GeneratedRegex("https?://([A-Za-z0-9.-]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HostPattern();

    [GeneratedRegex("""/resourceGroups/([^/'"\\\s]+)""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ResourceGroupPattern();

    [GeneratedRegex("/(?:certificates|keys|secrets)/[0-9A-Za-z-]+/([0-9a-fA-F]{32})(?![0-9A-Za-z])")]
    private static partial Regex VersionPattern();

    [GeneratedRegex("""(?:\$|%24)skiptoken=([^&\s"]+)""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex UrlSkipTokenPattern();

    [GeneratedRegex("""
        "\$skipToken"\s*:\s*"([^"]*)"
        """, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BodySkipTokenPattern();

    [GeneratedRegex(@"[A-Za-z0-9-]+\.onmicrosoft\.com", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex TenantDomainPattern();

    [GeneratedRegex(@"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")]
    private static partial Regex MailAddressPattern();

    [GeneratedRegex(@"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")]
    private static partial Regex TokenPattern();
}

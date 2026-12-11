// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Core;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>A request with a body. None of the reads on the allowlist has one; only the one POST, the Resource Graph query, does.</summary>
public class ReadOnlyGuardBodyTests
{
    private const string Body = "{\"marker-of-the-body\":1}";

    private static Request WithBody(string method, string url, string body = Body)
    {
        var request = TestRequests.Create(method, url);
        request.Content = RequestContent.Create(System.Text.Encoding.ASCII.GetBytes(body));
        return request;
    }

    // Reads of each kind of client.
    public static TheoryData<string, AzureClientKind> Reads() => new()
    {
        { "https://management.azure.com/subscriptions?api-version=2022-12-01", AzureClientKind.ResourceManager },
        { "https://management.azure.com/tenants?api-version=2022-12-01", AzureClientKind.ResourceManager },
        { "https://kv-qday-main.vault.azure.net/certificates?api-version=2026-04-01", AzureClientKind.KeyVaultCertificates },
        { "https://kv-qday-main.vault.azure.net/certificates/x?api-version=2026-04-01", AzureClientKind.KeyVaultCertificates },
        { "https://kv-qday-main.vault.azure.net/keys?api-version=2026-04-01", AzureClientKind.KeyVaultKeys },
        { "https://kv-qday-main.vault.azure.net/keys/x/?api-version=2026-04-01", AzureClientKind.KeyVaultKeys },
    };

    [Theory]
    [MemberData(nameof(Reads))]
    public void A_read_is_allowed_without_a_body_and_refused_with_one(string url, AzureClientKind client)
    {
        var guard = TestGuards.For(ResolvedEnvironment.Public, new Uri(url), client);

        guard.Check(TestRequests.Create("GET", url));
        guard.Check("GET", new Uri(url), [], hasBody: false);
        var fromRequest = Assert.Throws<ReadOnlyGuardException>(() => guard.Check(WithBody("GET", url)));
        var fromParts = Assert.Throws<ReadOnlyGuardException>(() => guard.Check("GET", new Uri(url), [], hasBody: true));

        Assert.EndsWith(": a request on this path must not carry a body.", fromRequest.Message, StringComparison.Ordinal);
        Assert.Equal(fromRequest.Message, fromParts.Message);
        Assert.DoesNotContain("marker-of-the-body", fromRequest.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("api-version", fromRequest.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void The_one_post_on_the_allowlist_may_carry_a_body()
    {
        const string Url = "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01";
        var guard = ReadOnlyGuard.ForResourceManager(ResolvedEnvironment.Public);

        guard.Check(WithBody("POST", Url));
        guard.Check("POST", new Uri(Url), [], hasBody: true);
    }

    [Fact]
    public void A_body_of_no_bytes_is_a_body()
    {
        const string Url = "https://kv-qday-main.vault.azure.net/keys?api-version=2026-04-01";
        var guard = ReadOnlyGuard.ForKeyVault(ResolvedEnvironment.Public, "kv-qday-main.vault.azure.net");

        var refusal = Assert.Throws<ReadOnlyGuardException>(() => guard.Check(WithBody("GET", Url, string.Empty)));

        Assert.Contains("must not carry a body", refusal.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_request_that_is_refused_for_another_reason_says_that_reason()
    {
        // The body rule comes after the route and the method: a write is named as a write.
        var guard = ReadOnlyGuard.ForKeyVault(ResolvedEnvironment.Public, "kv-qday-main.vault.azure.net");

        var refusal = Assert.Throws<ReadOnlyGuardException>(() => guard.Check(WithBody("PUT", "https://kv-qday-main.vault.azure.net/keys/x/?api-version=2026-04-01")));

        Assert.Contains("the method is not allowed on this path", refusal.Message, StringComparison.Ordinal);
    }
}

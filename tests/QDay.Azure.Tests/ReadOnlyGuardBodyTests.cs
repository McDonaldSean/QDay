// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Core;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>A request with a body. None of the reads on the allowlist has one; only the one POST, the Resource Graph query, does.</summary>
public class ReadOnlyGuardBodyTests
{
    private const string Body = "{\"marker-of-the-body\":1}";

    public static TheoryData<string> FixtureNames => ReadOnlyGuardTests.FixtureNames;

    private static Request WithBody(string method, string url, string body = Body)
    {
        var request = TestRequests.Create(method, url);
        request.Content = RequestContent.Create(System.Text.Encoding.ASCII.GetBytes(body));
        return request;
    }

    [Theory]
    [MemberData(nameof(FixtureNames))]
    public void A_read_with_a_body_is_refused_and_the_one_post_may_carry_one(string fixtureName)
    {
        var (method, url) = TestRequests.OfFixture(fixtureName);
        var guard = TestGuards.For(ResolvedEnvironment.Public, new Uri(url), TestGuards.ClientOf(fixtureName));

        if (string.Equals(method, "POST", StringComparison.Ordinal))
        {
            guard.Check(WithBody(method, url));
            guard.Check(method, new Uri(url), [], hasBody: true);
            return;
        }

        Assert.Equal("GET", method);
        var fromRequest = Assert.Throws<ReadOnlyGuardException>(() => guard.Check(WithBody(method, url)));
        var fromParts = Assert.Throws<ReadOnlyGuardException>(() => guard.Check(method, new Uri(url), [], hasBody: true));

        Assert.EndsWith(": a request on this path must not carry a body.", fromRequest.Message, StringComparison.Ordinal);
        Assert.Equal(fromRequest.Message, fromParts.Message);
        Assert.DoesNotContain("marker-of-the-body", fromRequest.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("api-version", fromRequest.Message, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(FixtureNames))]
    public void The_same_request_without_a_body_is_allowed(string fixtureName)
    {
        var (method, url) = TestRequests.OfFixture(fixtureName);
        var guard = TestGuards.For(ResolvedEnvironment.Public, new Uri(url), TestGuards.ClientOf(fixtureName));

        guard.Check(method, new Uri(url), [], hasBody: false);
        guard.Check(method, new Uri(url), []);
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

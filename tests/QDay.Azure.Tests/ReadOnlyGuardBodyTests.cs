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

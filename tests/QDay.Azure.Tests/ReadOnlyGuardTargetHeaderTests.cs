// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>Section 17.7: headers that select another target than the one the URI names are refused, on an otherwise allowed request.</summary>
public class ReadOnlyGuardTargetHeaderTests
{
    private const string MainHost = "kv-qday-main.vault.azure.net";

    public static TheoryData<string, string> TargetHeaders()
    {
        var data = new TheoryData<string, string>();
        foreach (var kind in new[] { "rm", "vault" })
        {
            foreach (var name in new[] { "X-Original-URL", "X-Rewrite-URL", "X-Forwarded-Host", "X-Original-Host", "X-Host", "Forwarded" })
            {
                data.Add(kind, name);
                data.Add(kind, name.ToUpperInvariant());
                data.Add(kind, name.ToLowerInvariant());
            }
        }

        return data;
    }

    private static ReadOnlyGuard GuardOf(string kind) =>
        kind == "rm" ? ReadOnlyGuard.ForResourceManager(ResolvedEnvironment.Public) : ReadOnlyGuard.ForCertificateVault(ResolvedEnvironment.Public, MainHost);

    private static string UrlOf(string kind) =>
        kind == "rm" ? "https://management.azure.com/subscriptions?api-version=2022-12-01" : "https://" + MainHost + "/certificates?api-version=2026-04-01";

    [Fact]
    public void The_request_without_the_header_is_allowed_for_both_guards()
    {
        GuardOf("rm").Check(TestRequests.Create("GET", UrlOf("rm")));
        GuardOf("vault").Check(TestRequests.Create("GET", UrlOf("vault")));
    }

    [Theory]
    [MemberData(nameof(TargetHeaders))]
    public void A_header_that_could_select_another_target_is_refused(string kind, string header)
    {
        var exception = Assert.Throws<ReadOnlyGuardException>(() => GuardOf(kind).Check(TestRequests.Create("GET", UrlOf(kind), header)));

        Assert.Contains("the request carries a header that could select another target", exception.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("test-header-value", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(TargetHeaders))]
    public void A_header_that_could_select_another_target_is_refused_by_the_overload_with_names(string kind, string header)
    {
        var exception = Assert.Throws<ReadOnlyGuardException>(() => GuardOf(kind).Check("GET", new Uri(UrlOf(kind)), [header]));

        Assert.Contains("could select another target", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("rm", "Host", "the request carries a Host header")]
    [InlineData("vault", "host", "the request carries a Host header")]
    [InlineData("rm", "X-HTTP-Method-Override", "the request carries a method-override header")]
    [InlineData("vault", "x-method-override", "the request carries a method-override header")]
    public void The_rule_texts_of_the_Host_and_method_override_headers_are_kept(string kind, string header, string rule)
    {
        var exception = Assert.Throws<ReadOnlyGuardException>(() => GuardOf(kind).Check(TestRequests.Create("GET", UrlOf(kind), header)));

        Assert.Contains(rule, exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("rm", "x-ms-client-request-id")]
    [InlineData("rm", "traceparent")]
    [InlineData("vault", "x-ms-return-client-request-id")]
    [InlineData("vault", "User-Agent")]
    [InlineData("vault", "X-Forwarded-For")]
    public void The_tracing_headers_of_the_sdk_are_still_allowed(string kind, string header)
    {
        GuardOf(kind).Check(TestRequests.Create("GET", UrlOf(kind), header));
    }
}

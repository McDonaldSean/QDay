// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

using Azure;
using Azure.Core;
using Azure.Core.Pipeline;
using Azure.Identity;
using Azure.ResourceManager;
using Azure.ResourceManager.ResourceGraph;
using Azure.ResourceManager.ResourceGraph.Models;
using Azure.ResourceManager.Resources;

using QDay.Azure.Internal;
using QDay.Core.Model;

namespace QDay.Azure.Tests;

public partial class AzureErrorsTests
{
    private static readonly Uri MainVault = new("https://kv-qday-main.vault.azure.net/");

    public static TheoryData<string, SkipReason, string> RefusingVaults() => new()
    {
        { "rbac", SkipReason.Forbidden, "ForbiddenByRbac" },
        { "policy", SkipReason.Forbidden, "AccessDenied" },
        { "firewall", SkipReason.NetworkDenied, "ForbiddenByFirewall" },
        { "private", SkipReason.NetworkDenied, "ForbiddenByConnection" },
    };

    public static TheoryData<int, string?, SkipReason, string> StatusCases() => new()
    {
        { 401, null, SkipReason.AuthenticationFailed, "Http401" },
        { 403, null, SkipReason.Forbidden, "Http403" },
        { 404, null, SkipReason.NotFound, "Http404" },
        { 429, null, SkipReason.Throttled, "Http429" },
        { 400, null, SkipReason.Error, "Http400" },
        { 500, null, SkipReason.Error, "Http500" },
        { 503, null, SkipReason.Error, "Http503" },
        { 401, "InvalidAuthenticationTokenTenant", SkipReason.TenantMismatch, "InvalidAuthenticationTokenTenant" },
        { 400, "invalidauthenticationtokentenant", SkipReason.TenantMismatch, "invalidauthenticationtokentenant" },
        { 400, "ManagementGroupsNotFoundInTenant", SkipReason.NotFound, "ManagementGroupsNotFoundInTenant" },
        { 404, "SubscriptionNotFound", SkipReason.NotFound, "SubscriptionNotFound" },
        { 404, "CertificateNotFound", SkipReason.NotFound, "CertificateNotFound" },
        { 404, "VaultNotFound", SkipReason.NotFound, "VaultNotFound" },
        { 400, "VAULTNOTFOUND", SkipReason.NotFound, "VAULTNOTFOUND" },
        { 403, "ForbiddenByFirewall", SkipReason.NetworkDenied, "ForbiddenByFirewall" },
        { 403, "forbiddenbyconnection", SkipReason.NetworkDenied, "forbiddenbyconnection" },
        { 403, "ForbiddenByRbac", SkipReason.Forbidden, "ForbiddenByRbac" },
        { 403, "AccessDenied", SkipReason.Forbidden, "AccessDenied" },
        { 409, "Conflict", SkipReason.Error, "Conflict" },
        { 403, "has white space", SkipReason.Forbidden, "Http403" },
        { 403, "tab\there", SkipReason.Forbidden, "Http403" },
        { 500, "a:b", SkipReason.Error, "Http500" },
        { 500, "", SkipReason.Error, "Http500" },
    };

    [GeneratedRegex("^[A-Za-z0-9_.-]{1,64}$")]
    private static partial Regex CodePattern();

    [GeneratedRegex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")]
    private static partial Regex GuidPattern();

    [GeneratedRegex(@"\d{1,3}(\.\d{1,3}){3}")]
    private static partial Regex Ipv4Pattern();

    private static AzureClientFactory CreateFactory(AzureTestHarness harness, Action<AzureClientKind, ClientOptions>? configure = null) =>
        new(AzureSettings.Create(harness.CreateOptions(configure: configure)));

    private static (SkipReason Reason, string Code) Map(Exception exception)
    {
        Assert.True(AzureErrors.TryMap(exception, out var reason, out var code), "The exception should have been mapped.");
        return (reason, code);
    }

    private static async Task<Exception> ListFailureAsync(AzureClientFactory factory, string vault)
    {
        var client = factory.CreateCertificateClient(new Uri($"https://kv-qday-{vault}.vault.azure.net/"));
        var exception = await Record.ExceptionAsync(async () =>
        {
            await foreach (var unused in client.GetPropertiesOfCertificatesAsync(false, TestContext.Current.CancellationToken))
            {
                break;
            }
        });

        return Assert.IsAssignableFrom<Exception>(exception);
    }

    [Theory]
    [MemberData(nameof(RefusingVaults))]
    public async Task A_vault_that_refuses_the_list_maps_by_its_inner_error_code(string vault, SkipReason expectedReason, string expectedCode)
    {
        using var harness = new AzureTestHarness();

        var exception = await ListFailureAsync(CreateFactory(harness), vault);

        Assert.IsType<RequestFailedException>(exception);
        Assert.Equal((expectedReason, expectedCode), Map(exception));
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task A_certificate_that_does_not_exist_is_not_found()
    {
        using var harness = new AzureTestHarness();
        var client = CreateFactory(harness).CreateCertificateClient(MainVault);

        var exception = await Assert.ThrowsAsync<RequestFailedException>(async () => await client.GetCertificateAsync("qday-does-not-exist", TestContext.Current.CancellationToken));

        Assert.Equal(404, exception.Status);
        Assert.Equal((SkipReason.NotFound, "CertificateNotFound"), Map(exception));
    }

    [Fact]
    public async Task A_subscription_that_does_not_exist_is_not_found()
    {
        using var harness = new AzureTestHarness();
        var arm = CreateFactory(harness).ArmClient;

        var exception = await Assert.ThrowsAsync<RequestFailedException>(
            async () => await arm.GetSubscriptions().GetAsync("00000000-0000-0000-0000-00000000dead", TestContext.Current.CancellationToken));

        Assert.Equal((SkipReason.NotFound, "SubscriptionNotFound"), Map(exception));
    }

    [Fact]
    public async Task A_management_group_that_does_not_exist_is_found_in_the_details_of_a_bad_request()
    {
        using var harness = new AzureTestHarness();
        var content = new ResourceQueryContent(ResourceGraphQueries.Subscriptions)
        {
            Options = new ResourceQueryRequestOptions { ResultFormat = ResultFormat.ObjectArray },
        };
        content.ManagementGroups.Add("qday-does-not-exist");

        var exception = await SendGraphAsync(harness, content);

        Assert.Equal(400, Assert.IsType<RequestFailedException>(exception).Status);
        Assert.Equal((SkipReason.NotFound, "ManagementGroupsNotFoundInTenant"), Map(exception));
    }

    [Fact]
    public async Task A_query_that_is_refused_takes_the_first_detail_code()
    {
        using var harness = new AzureTestHarness();
        var content = new ResourceQueryContent("resources | where nosuchcolumn_qday ==")
        {
            Options = new ResourceQueryRequestOptions { ResultFormat = ResultFormat.ObjectArray },
        };
        content.Subscriptions.Add("11111111-1111-1111-1111-111111111111");

        var exception = await SendGraphAsync(harness, content);

        Assert.Equal((SkipReason.Error, "InvalidQuery"), Map(exception));
    }

    private static async Task<Exception> SendGraphAsync(AzureTestHarness harness, ResourceQueryContent content)
    {
        var arm = CreateFactory(harness).ArmClient;
        TenantResource? tenant = null;
        await foreach (var item in arm.GetTenants().GetAllAsync(TestContext.Current.CancellationToken))
        {
            tenant = item;
            break;
        }

        Assert.NotNull(tenant);
        var exception = await Record.ExceptionAsync(async () => await tenant.GetResourcesAsync(content, TestContext.Current.CancellationToken));
        harness.AssertNoUnmatched();
        return Assert.IsAssignableFrom<Exception>(exception);
    }

    [Fact]
    public async Task A_vault_name_that_does_not_resolve_is_unreachable()
    {
        using var harness = new AzureTestHarness();

        var exception = await ListFailureAsync(CreateFactory(harness), "missing");

        var failed = Assert.IsType<RequestFailedException>(exception);
        Assert.Equal(0, failed.Status);
        Assert.Equal((SkipReason.Unreachable, "NameResolutionError"), Map(exception));
    }

    [Fact]
    public async Task When_the_retries_run_out_the_last_attempt_decides()
    {
        using var harness = new AzureTestHarness();
        var factory = CreateFactory(harness, (_, options) =>
        {
            options.Retry.MaxRetries = 2;
            options.Retry.Delay = TimeSpan.FromMilliseconds(1);
            options.Retry.MaxDelay = TimeSpan.FromMilliseconds(2);
            options.Retry.Mode = RetryMode.Fixed;
        });

        var exception = await ListFailureAsync(factory, "missing");

        // The SDK throws an AggregateException of the three attempts; the mapper looks at the last one.
        var aggregate = Assert.IsType<AggregateException>(exception);
        Assert.Equal(3, aggregate.InnerExceptions.Count);
        Assert.Equal((SkipReason.Unreachable, "NameResolutionError"), Map(exception));
    }

    [Theory]
    [MemberData(nameof(StatusCases))]
    public void A_status_and_an_error_code_map_to_a_reason(int status, string? errorCode, SkipReason expectedReason, string expectedCode)
    {
        var exception = new RequestFailedException(status, "A message with 11111111-1111-1111-1111-111111111111 and 203.0.113.10 in it.", errorCode, innerException: null);

        Assert.Equal((expectedReason, expectedCode), Map(exception));
    }

    [Fact]
    public void A_code_of_64_characters_is_usable_and_one_of_65_is_not()
    {
        // 'z' is not a hexadecimal digit: a run of 32 'a' would be refused by the rule against 32 hex digits in a row.
        Assert.Equal(new string('z', 64), Map(new RequestFailedException(500, "m", new string('z', 64), null)).Code);
        Assert.Equal("Http500", Map(new RequestFailedException(500, "m", new string('z', 65), null)).Code);
    }

    [Theory]
    [InlineData("""{"error":{"code":"Forbidden","innererror":{"code":"ForbiddenByRbac"},"details":[{"code":"Detail"}]}}""", "ForbiddenByRbac")]
    [InlineData("""{"error":{"code":"Forbidden","details":[{"code":"Detail"},{"code":"Second"}]}}""", "Detail")]
    [InlineData("""{"error":{"code":"Forbidden"}}""", "Forbidden")]
    [InlineData("""{"error":{"code":"Forbidden","innererror":{"code":"has white space"},"details":[{"code":"Detail"}]}}""", "Detail")]
    [InlineData("""{"error":{"code":"Forbidden","innererror":{"code":"has white space"},"details":[{"code":"also bad"}]}}""", "Forbidden")]
    [InlineData("""{"error":{"code":"has white space","innererror":{"code":7},"details":[]}}""", "Http403")]
    [InlineData("""{"error":{"innererror":{"code":""},"details":{"code":"NotAnArray"}}}""", "Http403")]
    [InlineData("""{"error":"text"}""", "Http403")]
    [InlineData("""{"code":"AtTheRoot"}""", "AtTheRoot")]
    [InlineData("""[1,2,3]""", "Http403")]
    [InlineData("this is not json", "Http403")]
    [InlineData("", "Http403")]
    public void The_code_comes_from_the_response_body_in_the_documented_order(string body, string expectedCode)
    {
        var exception = new RequestFailedException(new StubResponse(403, body));

        Assert.Equal(expectedCode, Map(exception).Code);
    }

    private static string BodyWithInnerCode(string inner) =>
        "{\"error\":{\"code\":\"Forbidden\",\"innererror\":{\"code\":\"" + inner + "\"},\"details\":[{\"code\":\"NextCandidate\"}]}}";

    // Rule 1 of 15.6: the code starts with a letter.
    [Theory]
    [InlineData("1ForbiddenByRbac")]
    [InlineData("9")]
    [InlineData("_ForbiddenByRbac")]
    [InlineData("-ForbiddenByRbac")]
    [InlineData(".ForbiddenByRbac")]
    public void A_code_that_does_not_start_with_a_letter_is_replaced_by_the_next_candidate(string unusable)
    {
        var exception = new RequestFailedException(new StubResponse(403, BodyWithInnerCode(unusable)));

        Assert.Equal("NextCandidate", Map(exception).Code);
    }

    // Rule 2 of 15.6: no GUID-shaped run and no run of 32 hex digits.
    [Theory]
    [InlineData("Object33333333-3333-3333-3333-333333333333")]
    [InlineData("Oid-00000000-0000-0000-0000-0000000000aB-end")]
    [InlineData("Tenant_33333333-3333-3333-3333-333333333333")]
    [InlineData("T33333333-3333-3333-3333-333333333333")]
    [InlineData("Oid0123456789abcdef0123456789abcdef")]
    [InlineData("Oid0123456789ABCDEF0123456789ABCDEFtrailing")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
    [InlineData("Zed.00000000000000000000000000000000")]
    public void A_code_with_a_guid_or_32_hex_digits_is_replaced_by_the_next_candidate(string unusable)
    {
        var exception = new RequestFailedException(new StubResponse(403, BodyWithInnerCode(unusable)));

        Assert.Equal("NextCandidate", Map(exception).Code);
    }

    // Rule 3 of 15.6: no four dot-separated groups of 1 to 3 digits.
    [Theory]
    [InlineData("Client203.0.113.10")]
    [InlineData("Ip.10.0.0.1")]
    [InlineData("A1.2.3.4")]
    [InlineData("Addr_192.168.1.1_x")]
    [InlineData("Ip255.255.255.255")]
    [InlineData("Ip1234.5.6.7")]
    [InlineData("Ip1.2.3.4567")]
    [InlineData("Ip1.2.3.4.5")]
    [InlineData("Ip0.0.0.0")]
    public void A_code_with_an_ipv4_address_is_replaced_by_the_next_candidate(string unusable)
    {
        var exception = new RequestFailedException(new StubResponse(403, BodyWithInnerCode(unusable)));

        Assert.Equal("NextCandidate", Map(exception).Code);
    }

    // What the three rules must not refuse: they are narrow on purpose.
    [Theory]
    [InlineData("ForbiddenByRbac")]
    [InlineData("a")]
    [InlineData("Err.1.2.3")]
    [InlineData("Err203.0.113")]
    [InlineData("Err1.2.3-4")]
    [InlineData("Err-1234-5678-9")]
    [InlineData("Code12345678-1234-1234-1234-12345678901")]
    [InlineData("Zoo0123456789abcdef0123456789abcde")]
    [InlineData("Zed-0123456789abcdef-0123456789abcdef")]
    [InlineData("Version_2026-04-01")]
    [InlineData("Ip1.2.x.4")]
    [InlineData("Ip1..2.3.4")]
    public void A_code_that_only_looks_a_little_like_one_of_the_refused_shapes_is_kept(string usable)
    {
        var exception = new RequestFailedException(new StubResponse(403, BodyWithInnerCode(usable)));

        Assert.Equal(usable, Map(exception).Code);
    }

    [Fact]
    public void A_code_with_a_guid_or_an_ip_address_in_every_place_ends_as_the_http_status()
    {
        const string Guid = "Oid33333333-3333-3333-3333-333333333333";
        var body = "{\"error\":{\"code\":\"" + Guid + "\",\"innererror\":{\"code\":\"Ip203.0.113.10\"},\"details\":[{\"code\":\"9Digit\"}]}}";

        Assert.Equal("Http403", Map(new RequestFailedException(new StubResponse(403, body))).Code);
        Assert.Equal("Http404", Map(new RequestFailedException(404, "m", Guid, null)).Code);
        Assert.Equal("Http500", Map(new RequestFailedException(500, "m", "Ip203.0.113.10", null)).Code);
        Assert.Equal("Http429", Map(new RequestFailedException(429, "m", "1StartsWithADigit", null)).Code);
        Assert.Equal((SkipReason.Throttled, "Http429"), Map(new RequestFailedException(429, "m", "Oid0123456789abcdef0123456789abcdef", null)));
    }

    [Fact]
    public void The_sdks_own_error_code_is_used_when_the_body_has_none_that_is_usable()
    {
        var response = new StubResponse(403, """{"error":{"code":"Forbidden"}}""");
        var exception = new RequestFailedException(response);
        Assert.Equal("Forbidden", exception.ErrorCode);

        var constructed = new RequestFailedException(403, "message", "SdkCode", null);

        Assert.Equal("Forbidden", Map(exception).Code);
        Assert.Equal("SdkCode", Map(constructed).Code);
    }

    [Fact]
    public void The_message_and_the_body_never_reach_the_code()
    {
        var body = """{"error":{"code":"Forbidden","message":"Caller: oid=33333333-3333-3333-3333-333333333333; Client address: 203.0.113.10"}}""";
        var exception = new RequestFailedException(new StubResponse(403, body));

        var (_, code) = Map(exception);

        Assert.Equal("Forbidden", code);
        Assert.DoesNotContain("33333333", code, StringComparison.Ordinal);
        Assert.DoesNotContain("203.0.113.10", code, StringComparison.Ordinal);
    }

    [Fact]
    public void An_exception_with_a_scan_integrity_exception_is_never_mapped()
    {
        var guard = new ReadOnlyGuardException("refused");
        Exception[] cases =
        [
            guard,
            new AggregateException(guard),
            new AggregateException(new RequestFailedException(500, "x"), guard),
            new AggregateException(new AggregateException(new AggregateException(guard))),
            new RequestFailedException(0, "wrapped", guard),
            new InvalidOperationException("outer", guard),
            new QDay.Core.Scanning.ScanIntegrityException("plain"),
            new AggregateException(new OperationCanceledException(), guard),
        ];

        foreach (var exception in cases)
        {
            Assert.False(AzureErrors.TryMap(exception, out _, out var code));
            Assert.Empty(code);
        }
    }

    [Fact]
    public void A_cancellation_is_always_a_timeout_whoever_cancelled()
    {
        // Section 20.1: TryMap does not know a token. Whether the caller cancelled is decided in the catch of the reader and of the Resource Graph client
        // (CancellationOfTheCallerTests, RetryThenCancelTests and VaultListingCancellationTests). The token of the exception is the one of a source that was cancelled.
        using var source = new CancellationTokenSource();
        source.Cancel();
        Exception[] cases =
        [
            new OperationCanceledException(),
            new TaskCanceledException(),
            new OperationCanceledException(source.Token),
            new TaskCanceledException("x", null, source.Token),
            new AggregateException(new OperationCanceledException(), new TaskCanceledException()),
            new AggregateException(new AggregateException(new OperationCanceledException())),
            new AggregateException(new RequestFailedException(500, "x"), new OperationCanceledException()),
        ];

        foreach (var exception in cases)
        {
            Assert.Equal((SkipReason.Unreachable, "Timeout"), Map(exception));
        }
    }

    [Fact]
    public void An_aggregate_that_ends_in_a_cancellation_is_a_timeout_and_one_that_starts_with_it_is_its_last_attempt()
    {
        Assert.Equal((SkipReason.Unreachable, "Timeout"), Map(new AggregateException(new IOException("first"), new TaskCanceledException("last"))));
        Assert.Equal((SkipReason.Unreachable, "NoResponse"), Map(new AggregateException(new TaskCanceledException("first"), new IOException("last"))));
        Assert.False(AzureErrors.TryMap(new AggregateException(), out _, out _));
    }

    [Fact]
    public void A_cancellation_that_was_not_requested_is_a_timeout()
    {
        Assert.Equal((SkipReason.Unreachable, "Timeout"), Map(new OperationCanceledException()));
        Assert.Equal((SkipReason.Unreachable, "Timeout"), Map(new TaskCanceledException()));
        Assert.Equal((SkipReason.Unreachable, "Timeout"), Map(new TimeoutException()));
        Assert.Equal((SkipReason.Unreachable, "Timeout"), Map(new AggregateException(new TimeoutException())));
    }

    [Fact]
    public void An_aggregate_is_replaced_by_its_last_flattened_inner_exception()
    {
        var aggregate = new AggregateException(
            new RequestFailedException(403, "first"),
            new AggregateException(new RequestFailedException(500, "second"), new RequestFailedException(429, "last")));

        Assert.Equal((SkipReason.Throttled, "Http429"), Map(aggregate));
        Assert.False(AzureErrors.TryMap(new AggregateException(), out _, out _));
        Assert.False(AzureErrors.TryMap(new AggregateException(new RequestFailedException(429, "a"), TestFailures.NullReference()), out _, out _));
    }

    [Fact]
    public void A_request_with_no_response_is_unreachable_with_the_most_specific_code()
    {
        var socket = new SocketException((int)SocketError.HostNotFound);

        Assert.Equal(
            (SkipReason.Unreachable, "ConnectionError"),
            Map(new RequestFailedException(0, "m", new HttpRequestException(HttpRequestError.ConnectionError, "m"))));
        Assert.Equal(
            (SkipReason.Unreachable, "NameResolutionError"),
            Map(new RequestFailedException(0, "m", new HttpRequestException(HttpRequestError.NameResolutionError, "m", socket))));
        Assert.Equal(
            (SkipReason.Unreachable, "HostNotFound"),
            Map(new RequestFailedException(0, "m", new HttpRequestException(HttpRequestError.Unknown, "m", socket))));
        Assert.Equal(
            (SkipReason.Unreachable, "ConnectionError"),
            Map(new RequestFailedException(0, "m", new IOException("io", new HttpRequestException(HttpRequestError.ConnectionError, "m", socket)))));
        Assert.Equal((SkipReason.Unreachable, "HostNotFound"), Map(new RequestFailedException(0, "m", socket)));
        Assert.Equal((SkipReason.Unreachable, "Timeout"), Map(new RequestFailedException(0, "m", new TaskCanceledException())));
        Assert.Equal((SkipReason.Unreachable, "Timeout"), Map(new RequestFailedException(0, "m", new TimeoutException())));
        Assert.Equal((SkipReason.Unreachable, "NoResponse"), Map(new RequestFailedException(0, "m")));
        Assert.Equal((SkipReason.Unreachable, "NoResponse"), Map(new RequestFailedException(0, "m", new InvalidOperationException("x"))));
    }

    [Fact]
    public void A_failed_sign_in_maps_to_the_name_of_the_exception_type()
    {
        Assert.Equal((SkipReason.AuthenticationFailed, nameof(AuthenticationFailedException)), Map(new AuthenticationFailedException("message with a tenant")));
        Assert.Equal((SkipReason.AuthenticationFailed, nameof(CredentialUnavailableException)), Map(new CredentialUnavailableException("az login needed")));
    }

    [Fact]
    public void Network_exceptions_that_the_sdk_did_not_wrap_are_unreachable()
    {
        Assert.Equal((SkipReason.Unreachable, "NameResolutionError"), Map(new HttpRequestException(HttpRequestError.NameResolutionError, "m")));
        Assert.Equal((SkipReason.Unreachable, "NoResponse"), Map(new HttpRequestException("m")));
        Assert.Equal((SkipReason.Unreachable, "NoResponse"), Map(new IOException("m")));
        Assert.Equal((SkipReason.Unreachable, "ConnectionRefused"), Map(new SocketException((int)SocketError.ConnectionRefused)));
        Assert.Equal((SkipReason.Unreachable, "ConnectionReset"), Map(new IOException("m", new SocketException((int)SocketError.ConnectionReset))));
    }

    [Fact]
    public void Anything_else_is_a_bug_and_is_not_mapped()
    {
        Exception[] cases =
        [
            TestFailures.NullReference(),
            new NotSupportedException(),
            new NotImplementedException("bug"),
            new DivideByZeroException("bug"),
        ];

        foreach (var exception in cases)
        {
            Assert.False(AzureErrors.TryMap(exception, out var reason, out var code), exception.GetType().Name);
            Assert.Equal(SkipReason.Unknown, reason);
            Assert.Empty(code);
        }
    }

    // A2: the page call of the subscription list turns the NullReferenceException of the SDK into an unreadable answer itself. The shared mapping does not: a NullReferenceException
    // out of QDay's own code, or of a credential, is a bug, and stays one for both entry points.
    [Fact]
    public void A_null_reference_is_a_bug_for_both_entry_points_of_the_mapping()
    {
        var bug = TestFailures.NullReference();

        Assert.False(AzureErrors.TryMap(bug, out _, out _));
        Assert.False(AzureErrors.TryMapOwnCall(bug, out _, out _));
        Assert.False(AzureErrors.IsUnreadableAnswer(bug));
    }

    [Fact]
    public void A_null_exception_is_refused()
    {
        Assert.Throws<ArgumentNullException>(() => AzureErrors.TryMap(null!, out _, out _));
    }

    [Fact]
    public async Task No_code_of_any_fixture_holds_a_guid_an_ip_address_or_white_space()
    {
        using var harness = new AzureTestHarness();
        var options = new PlainClientOptions { Transport = new HttpClientTransport(harness.HttpClient) };
        options.Retry.MaxRetries = 0;
        var pipeline = HttpPipelineBuilder.Build(options);
        var mapped = new List<string>();

        foreach (var (name, _) in AzureFixtures.All())
        {
            var failure = await ReplayAsync(pipeline, name);
            if (failure is null)
            {
                continue;
            }

            Assert.True(AzureErrors.TryMap(failure, out _, out var code), name + " was not mapped.");
            Assert.Matches(CodePattern(), code);
            Assert.DoesNotMatch(GuidPattern(), code);
            Assert.DoesNotMatch(Ipv4Pattern(), code);
            Assert.DoesNotContain(code, char.IsWhiteSpace);
            mapped.Add(name);
        }

        // Guards against a loop that never maps anything: the fixtures hold refusals, a missing host and error statuses.
        Assert.Contains("kv-rbac-list", mapped);
        Assert.Contains("kv-missing-host", mapped);
        Assert.Contains("graph-bad-query", mapped);
        Assert.Contains("kv-main-challenge", mapped);
        Assert.True(mapped.Count >= 15, $"Only {mapped.Count} fixtures were mapped.");
        harness.AssertNoUnmatched();
    }

    [Theory]
    [InlineData("kv-main-challenge", SkipReason.AuthenticationFailed, "Unauthorized")]
    [InlineData("kv-main-bad-api-version", SkipReason.Error, "BadParameter")]
    [InlineData("kv-main-get-missing", SkipReason.NotFound, "CertificateNotFound")]
    [InlineData("kv-firewall-get", SkipReason.NetworkDenied, "ForbiddenByFirewall")]
    [InlineData("kv-private-get", SkipReason.NetworkDenied, "ForbiddenByConnection")]
    [InlineData("kv-rbac-get", SkipReason.Forbidden, "ForbiddenByRbac")]
    [InlineData("kv-policy-get", SkipReason.Forbidden, "AccessDenied")]
    [InlineData("arm-subscription-missing", SkipReason.NotFound, "SubscriptionNotFound")]
    [InlineData("graph-subscriptions-mg-missing", SkipReason.NotFound, "ManagementGroupsNotFoundInTenant")]
    [InlineData("graph-bad-query", SkipReason.Error, "InvalidQuery")]
    [InlineData("kv-missing-host", SkipReason.Unreachable, "NameResolutionError")]
    public async Task Recorded_failures_map_as_documented(string fixture, SkipReason expectedReason, string expectedCode)
    {
        using var harness = new AzureTestHarness();
        var options = new PlainClientOptions { Transport = new HttpClientTransport(harness.HttpClient) };
        options.Retry.MaxRetries = 0;
        var pipeline = HttpPipelineBuilder.Build(options);

        var failure = await ReplayAsync(pipeline, fixture);

        Assert.NotNull(failure);
        Assert.Equal((expectedReason, expectedCode), Map(failure));
    }

    // Sends the request that a fixture recorded through a real pipeline. It returns the exception the SDK would throw for the response, or null when the status is a success.
    private static async Task<Exception?> ReplayAsync(HttpPipeline pipeline, string fixtureName)
    {
        var text = AzureFixtures.All().Single(f => f.Name == fixtureName).Text;
        using var document = System.Text.Json.JsonDocument.Parse(text);
        var recorded = document.RootElement.GetProperty("request");

        var request = pipeline.CreateRequest();
        request.Method = new RequestMethod(recorded.GetProperty("method").GetString()!);
        request.Uri.Reset(new Uri(recorded.GetProperty("url").GetString()!));
        if (recorded.GetProperty("authenticated").GetBoolean())
        {
            request.Headers.Add("Authorization", "Bearer fake-token-for-tests");
        }

        if (recorded.TryGetProperty("body", out var body))
        {
            request.Headers.Add("Content-Type", "application/json");
            request.Content = RequestContent.Create(Encoding.UTF8.GetBytes(body.GetRawText()));
        }

        try
        {
            using var response = await pipeline.SendRequestAsync(request, TestContext.Current.CancellationToken);
            return response.IsError ? new RequestFailedException(response) : null;
        }
        catch (RequestFailedException ex)
        {
            return ex;
        }
    }

    // A response that holds its body in memory, for building a RequestFailedException with a body of the test's choosing.
    private sealed class StubResponse : Response
    {
        private readonly int _status;
        private readonly byte[] _body;

        public StubResponse(int status, string body)
        {
            _status = status;
            _body = Encoding.UTF8.GetBytes(body);
            ContentStream = new MemoryStream(_body);
        }

        public override string ClientRequestId { get; set; } = "stub";

        public override Stream? ContentStream { get; set; }

        public override string ReasonPhrase => ((HttpStatusCode)_status).ToString();

        public override int Status => _status;

        public override BinaryData Content => new(_body);

        public override void Dispose()
        {
            ContentStream?.Dispose();
        }

        protected override bool ContainsHeader(string name) => false;

        protected override IEnumerable<HttpHeader> EnumerateHeaders() => [];

        protected override bool TryGetHeader(string name, [NotNullWhen(true)] out string? value)
        {
            value = null;
            return false;
        }

        protected override bool TryGetHeaderValues(string name, [NotNullWhen(true)] out IEnumerable<string>? values)
        {
            values = null;
            return false;
        }
    }
}

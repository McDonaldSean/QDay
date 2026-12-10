// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Net;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

using QDay.Azure.Internal;
using QDay.Core.Model;

namespace QDay.Azure.Tests;

/// <summary>
/// The reader after section 17: what stops a vault, what is read twice (nothing), what a list that never ends costs, and what an answer that
/// cannot be read becomes. The tests of the earlier rounds are in <see cref="KeyVaultCertificateReaderTests"/>.
/// </summary>
public class KeyVaultCertificateReaderRobustnessTests
{
    private const string MainListUrl = "https://kv-qday-main.vault.azure.net/certificates?api-version=2026-04-01";

    // A well-formed answer from a proxy that is not the service, and the other bodies of 17.1.
    public static TheoryData<string> UnreadableBodies() => new()
    {
        "<html><body>The proxy says hello</body></html>",
        "{\"value\":\"x\"}",
        "{\"value\":[123]}",
        "[]",
    };

    public static TheoryData<string> StoppingFailures() => new()
    {
        "Throttled",
        "Unreachable",
        "AuthenticationFailed",
        "NetworkDenied",
    };

    private static KeyVaultCertificateReader CreateReader(AzureTestHarness harness, int? maxListed = null) =>
        maxListed is { } max ? new KeyVaultCertificateReader(harness.CreateClients(), max) : new KeyVaultCertificateReader(harness.CreateClients());

    private static Task<VaultReadResult> ReadAsync(KeyVaultCertificateReader reader, ILogger? logger = null) =>
        reader.ReadAsync(CertificateFixtures.MainVault(), logger ?? NullLogger.Instance, TestContext.Current.CancellationToken);

    private static bool IsMainList(RecordedRequest request) => CertificateFixtures.IsListOf(request, CertificateFixtures.MainHost);

    private static string ListOf(params string[] names) =>
        "{\"value\":[" + string.Join(",", names.Select(name => "{\"id\":\"https://kv-qday-main.vault.azure.net/certificates/" + name + "\",\"attributes\":{\"enabled\":true}}")) + "]}";

    private static string ListWithLink(string[] names, string nextLink) =>
        ListOf(names)[..^1] + ",\"nextLink\":\"" + nextLink + "\"}";

    private static HttpResponseMessage StoppingResponse(string failure) => failure switch
    {
        "Throttled" => CertificateFixtures.ServiceError(HttpStatusCode.TooManyRequests, "TooManyRequests"),
        "AuthenticationFailed" => CertificateFixtures.ServiceError(HttpStatusCode.Unauthorized, "Unauthorized"),
        "NetworkDenied" => FixtureReplayHandler.JsonResponse(HttpStatusCode.Forbidden, "{\"error\":{\"code\":\"Forbidden\",\"innererror\":{\"code\":\"ForbiddenByFirewall\"}}}"),
        _ => throw new HttpRequestException(HttpRequestError.ConnectionError, "The test refuses the connection."),
    };

    private static (SkipReason Reason, string Code) ExpectedOf(string failure) => failure switch
    {
        "Throttled" => (SkipReason.Throttled, "TooManyRequests"),
        "AuthenticationFailed" => (SkipReason.AuthenticationFailed, "Unauthorized"),
        "NetworkDenied" => (SkipReason.NetworkDenied, "ForbiddenByFirewall"),
        _ => (SkipReason.Unreachable, "ConnectionError"),
    };

    // 17.9: what stops a vault.

    [Theory]
    [MemberData(nameof(StoppingFailures))]
    public async Task A_failure_on_the_second_of_three_certificates_stops_the_vault(string failure)
    {
        using var harness = new AzureTestHarness();
        string[] names = ["rsa2048-leaf", "rsa2048-long", "ec-p256-leaf"];
        harness.Handler.Override(IsMainList, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, ListOf(names)));
        harness.Handler.Override(request => CertificateFixtures.IsGetOf(request, names[1]), _ => StoppingResponse(failure));

        var result = await ReadAsync(CreateReader(harness));

        Assert.Equal([names[0]], result.Assets.Select(asset => asset.Name));
        Assert.False(result.Completed);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal(ExpectedOf(failure), (skipped.Reason, skipped.ErrorCode));
        Assert.Equal("Microsoft.KeyVault/vaults", skipped.ResourceType);
        Assert.Equal(CertificateFixtures.MainArmId, skipped.ResourceId);
        Assert.DoesNotContain(harness.Handler.Requests, request => CertificateFixtures.IsGetOf(request, names[2]));
        Assert.Contains(harness.Handler.Requests, request => CertificateFixtures.IsGetOf(request, names[1]));
    }

    [Fact]
    public async Task A_list_that_fails_after_it_gave_a_name_and_a_read_that_stops_the_vault_make_one_entry_and_one_warning()
    {
        using var harness = new AzureTestHarness();
        var logs = new ListLoggerFactory();
        harness.Handler.Override(
            request => IsMainList(request) && !request.Url.Query.Contains("second-page", StringComparison.Ordinal),
            _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, ListWithLink(["rsa2048-leaf"], MainListUrl + "&$skiptoken=second-page")));
        harness.Handler.Override(
            request => IsMainList(request) && request.Url.Query.Contains("second-page", StringComparison.Ordinal),
            _ => CertificateFixtures.ServiceError(HttpStatusCode.TooManyRequests, "TooManyRequests"));
        harness.Handler.Override(request => CertificateFixtures.IsGetOf(request, "rsa2048-leaf"), _ => CertificateFixtures.ServiceError(HttpStatusCode.TooManyRequests, "TooManyRequests"));

        var result = await ReadAsync(CreateReader(harness), logs.CreateLogger("test"));

        Assert.Empty(result.Assets);
        Assert.False(result.Completed);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal((SkipReason.Throttled, "Microsoft.KeyVault/vaults"), (skipped.Reason, skipped.ResourceType));
        Assert.Contains(harness.Handler.Requests, request => CertificateFixtures.IsGetOf(request, "rsa2048-leaf"));
        Assert.Single(logs.Entries, entry => entry.Level == LogLevel.Warning);
    }

    [Fact]
    public async Task A_certificate_with_an_empty_cer_has_no_certificate_content()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(
            request => CertificateFixtures.IsGetOf(request, "rsa2048-leaf"),
            _ => FixtureReplayHandler.JsonResponse(
                HttpStatusCode.OK,
                "{\"id\":\"https://kv-qday-main.vault.azure.net/certificates/rsa2048-leaf/00000000000000000000000000000009\",\"cer\":\"\",\"attributes\":{\"enabled\":true}}"));

        var result = await ReadAsync(CreateReader(harness));

        var skipped = Assert.Single(result.Skipped);
        Assert.Equal((SkipReason.Unsupported, "NoCertificateContent"), (skipped.Reason, skipped.ErrorCode));
        Assert.Equal("https://kv-qday-main.vault.azure.net/certificates/rsa2048-leaf", skipped.ResourceId);
        Assert.Equal(11, result.Assets.Count);
    }

    [Fact]
    public async Task A_token_that_is_cancelled_while_the_second_certificate_is_read_throws_and_is_not_a_skipped_entry()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        harness.Handler.Override(IsMainList, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, ListOf("rsa2048-leaf", "rsa2048-long")));
        harness.Handler.Override(
            request => CertificateFixtures.IsGetOf(request, "rsa2048-long"),
            _ =>
            {
                source.Cancel();
                throw new OperationCanceledException(source.Token);
            });

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => CreateReader(harness).ReadAsync(CertificateFixtures.MainVault(), NullLogger.Instance, source.Token));
    }

    // 17.1: an answer that cannot be read.

    [Theory]
    [MemberData(nameof(UnreadableBodies))]
    public async Task A_list_that_cannot_be_read_skips_the_vault(string body)
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsMainList, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, body));
        var scanner = harness.CreateScanner();

        var scan = await scanner.GetVulnerableCertificatesAsync(CertificateFixtures.MainVaultUri, cancellationToken: TestContext.Current.CancellationToken);

        Assert.False(scan.IsComplete);
        Assert.Equal(0, scan.CertificatesExamined);
        Assert.Empty(scan.Certificates);
        var skipped = Assert.Single(scan.Skipped);
        Assert.Equal((SkipReason.Error, "UnreadableResponse", "Microsoft.KeyVault/vaults"), (skipped.Reason, skipped.ErrorCode, skipped.ResourceType));
    }

    [Theory]
    [MemberData(nameof(UnreadableBodies))]
    public async Task A_second_page_that_cannot_be_read_skips_the_vault_and_the_names_before_it_are_still_read(string body)
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Alias("kv-main-list", "kv-main-list-page1");
        harness.Handler.Override(
            request => IsMainList(request) && request.Url.Query.Contains("fixture-skiptoken-kv-1", StringComparison.Ordinal),
            _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, body));
        var scanner = harness.CreateScanner();

        var scan = await scanner.GetVulnerableCertificatesAsync(CertificateFixtures.MainVaultUri, cancellationToken: TestContext.Current.CancellationToken);

        Assert.False(scan.IsComplete);
        Assert.Equal(5, scan.CertificatesExamined);
        var skipped = Assert.Single(scan.Skipped);
        Assert.Equal((SkipReason.Error, "UnreadableResponse", "Microsoft.KeyVault/vaults"), (skipped.Reason, skipped.ErrorCode, skipped.ResourceType));
    }

    // For one certificate, a body that is not JSON and one that is an array cannot be read. An object without a cer (the two other bodies) can be read:
    // it is a certificate without content, which is a skipped entry too.
    [Theory]
    [InlineData("<html><body>The proxy says hello</body></html>")]
    [InlineData("[]")]
    public async Task A_certificate_that_cannot_be_read_is_skipped_and_the_other_eleven_are_there(string body)
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(request => CertificateFixtures.IsGetOf(request, "rsa2048-leaf"), _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, body));
        var scanner = harness.CreateScanner();

        var scan = await scanner.GetVulnerableCertificatesAsync(CertificateFixtures.MainVaultUri, cancellationToken: TestContext.Current.CancellationToken);

        AssertOneCertificateUnreadable(scan);
    }

    [Theory]
    [InlineData("{\"value\":\"x\"}")]
    [InlineData("{\"value\":[123]}")]
    public async Task A_certificate_answer_that_is_an_object_without_a_cer_is_a_skipped_certificate_without_content(string body)
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(request => CertificateFixtures.IsGetOf(request, "rsa2048-leaf"), _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, body));
        var scanner = harness.CreateScanner();

        var scan = await scanner.GetVulnerableCertificatesAsync(CertificateFixtures.MainVaultUri, cancellationToken: TestContext.Current.CancellationToken);

        Assert.False(scan.IsComplete);
        Assert.Equal(11, scan.CertificatesExamined);
        var skipped = Assert.Single(scan.Skipped);
        Assert.Equal((SkipReason.Unsupported, "NoCertificateContent", "https://kv-qday-main.vault.azure.net/certificates/rsa2048-leaf"), (skipped.Reason, skipped.ErrorCode, skipped.ResourceId));
    }

    [Fact]
    public async Task A_certificate_whose_cer_is_not_base64_is_skipped_and_the_other_eleven_are_there()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(
            request => CertificateFixtures.IsGetOf(request, "rsa2048-leaf"),
            _ => FixtureReplayHandler.JsonResponse(
                HttpStatusCode.OK,
                "{\"id\":\"https://kv-qday-main.vault.azure.net/certificates/rsa2048-leaf/00000000000000000000000000000009\",\"cer\":\"!!! this is not base64 !!!\",\"attributes\":{\"enabled\":true}}"));
        var scanner = harness.CreateScanner();

        var scan = await scanner.GetVulnerableCertificatesAsync(CertificateFixtures.MainVaultUri, cancellationToken: TestContext.Current.CancellationToken);

        AssertOneCertificateUnreadable(scan);
    }

    private static void AssertOneCertificateUnreadable(KeyVaultCertificateScan scan)
    {
        Assert.False(scan.IsComplete);
        Assert.Equal(11, scan.CertificatesExamined);
        Assert.Equal(11, scan.Certificates.Count);
        Assert.DoesNotContain(scan.Certificates, certificate => certificate.Asset.Name == "rsa2048-leaf");
        var skipped = Assert.Single(scan.Skipped);
        Assert.Equal((SkipReason.Error, "UnreadableResponse"), (skipped.Reason, skipped.ErrorCode));
        Assert.Equal("https://kv-qday-main.vault.azure.net/certificates/rsa2048-leaf", skipped.ResourceId);
        Assert.Equal("Microsoft.KeyVault/vaults/certificates", skipped.ResourceType);
    }

    // 17.3: the list is de-duplicated and bounded.

    [Fact]
    public async Task A_name_that_is_listed_twice_also_in_another_casing_is_read_once()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsMainList, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, ListOf("rsa2048-leaf", "RSA2048-LEAF", "rsa2048-leaf", "rsa2048-long", "Rsa2048-Long")));

        var result = await ReadAsync(CreateReader(harness));

        Assert.Equal(["rsa2048-leaf", "rsa2048-long"], result.Assets.Select(asset => asset.Name));
        Assert.True(result.Completed);
        Assert.Empty(result.Skipped);
        Assert.Equal(1, harness.Handler.Requests.Count(request => CertificateFixtures.IsGetOf(request, "rsa2048-leaf")));
        Assert.Equal(1, harness.Handler.Requests.Count(request => CertificateFixtures.IsGetOf(request, "rsa2048-long")));
        Assert.DoesNotContain(harness.Handler.Requests, request => request.Url.AbsolutePath.Contains("RSA2048", StringComparison.Ordinal) || request.Url.AbsolutePath.Contains("Rsa2048", StringComparison.Ordinal));
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task A_list_whose_every_page_links_to_itself_ends_with_one_skipped_vault_after_a_bounded_number_of_requests()
    {
        using var harness = new AzureTestHarness();
        var listRequests = 0;
        harness.Handler.Override(
            IsMainList,
            _ => Interlocked.Increment(ref listRequests) > 30
                ? CertificateFixtures.ServiceError(HttpStatusCode.InternalServerError, "InternalServerError")
                : FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, ListWithLink(["rsa2048-leaf"], MainListUrl + "&$skiptoken=the-same-page")));

        var result = await ReadAsync(CreateReader(harness));

        Assert.False(result.Completed);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal((SkipReason.Error, "RepeatedPagingLink", "Microsoft.KeyVault/vaults"), (skipped.Reason, skipped.ErrorCode, skipped.ResourceType));
        Assert.InRange(Volatile.Read(ref listRequests), 1, 3);

        // The names collected before the list was stopped are still read.
        Assert.Equal(["rsa2048-leaf"], result.Assets.Select(asset => asset.Name));
    }

    [Fact]
    public async Task A_list_of_more_names_than_the_maximum_ends_with_list_too_long_and_the_names_before_it_are_read()
    {
        using var harness = new AzureTestHarness();
        var names = CertificateFixtures.MainNames();

        var result = await ReadAsync(CreateReader(harness, maxListed: 5));

        Assert.False(result.Completed);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal((SkipReason.Error, "ListTooLong", "Microsoft.KeyVault/vaults"), (skipped.Reason, skipped.ErrorCode, skipped.ResourceType));
        Assert.Equal(names.Take(5), result.Assets.Select(asset => asset.Name));
        Assert.DoesNotContain(harness.Handler.Requests, request => CertificateFixtures.IsGetOf(request, names[5]));
    }

    [Fact]
    public async Task A_list_of_exactly_the_maximum_is_read_completely()
    {
        using var harness = new AzureTestHarness();

        var result = await ReadAsync(CreateReader(harness, maxListed: 12));

        Assert.True(result.Completed);
        Assert.Empty(result.Skipped);
        Assert.Equal(12, result.Assets.Count);
    }

    [Fact]
    public async Task Names_that_are_listed_twice_do_not_count_twice_against_the_maximum()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsMainList, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, ListOf("rsa2048-leaf", "RSA2048-LEAF", "rsa2048-long", "Rsa2048-Long")));

        var result = await ReadAsync(CreateReader(harness, maxListed: 2));

        Assert.True(result.Completed);
        Assert.Empty(result.Skipped);
        Assert.Equal(2, result.Assets.Count);
    }

    [Fact]
    public async Task A_list_of_empty_pages_that_never_ends_is_cut_off_with_list_too_long()
    {
        using var harness = new AzureTestHarness();
        var listRequests = 0;
        harness.Handler.Override(
            IsMainList,
            _ =>
            {
                var number = Interlocked.Increment(ref listRequests);
                return number > 30
                    ? CertificateFixtures.ServiceError(HttpStatusCode.InternalServerError, "InternalServerError")
                    : FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, ListWithLink([], MainListUrl + "&$skiptoken=page" + number.ToString(CultureInfo.InvariantCulture)));
            });

        var result = await ReadAsync(CreateReader(harness, maxListed: 3));

        Assert.False(result.Completed);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal((SkipReason.Error, "ListTooLong"), (skipped.Reason, skipped.ErrorCode));
        Assert.InRange(Volatile.Read(ref listRequests), 1, 6);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void A_maximum_below_one_is_refused(int maximum)
    {
        using var harness = new AzureTestHarness();

        Assert.Throws<ArgumentOutOfRangeException>(() => new KeyVaultCertificateReader(harness.CreateClients(), maximum));
    }
}

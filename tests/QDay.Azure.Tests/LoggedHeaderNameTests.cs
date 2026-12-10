// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;
using System.Diagnostics.Tracing;

using Azure.Core;
using Azure.Core.Diagnostics;
using Azure.Core.Pipeline;
using Azure.Security.KeyVault.Certificates;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>
/// Section 17.5: the SDK compares logged header names in a way that ignores some characters, so a name that only looks different from
/// <c>Authorization</c> can still make it log the bearer token. Only plain header names are allowed.
/// </summary>
public class LoggedHeaderNameTests
{
    private static readonly Uri MainVault = new("https://kv-qday-main.vault.azure.net/");

    // The look-alikes of the review, and the other names that must be refused.
    public static TheoryData<string> RefusedNames() => new()
    {
        "Author­ization",
        "Author​ization",
        "Authorization\0",
        "Authorizıation",
        " Authorization",
        "Authorization ",
        "x-ms-authorization-auxiliary",
        "X-MS-Authorization-Auxiliary",
        "Authorization",
        "AUTHORIZATION",
        "authorization",
        "*",
        "Authorİzation",
        "Authorization\r\nX-Injected: 1",
        "Author:ization",
        "Auth orization",
        "Author(ization)",
        "x-ms-Key",
        string.Empty,
    };

    public static TheoryData<AzureClientKind, string> RefusedNamesForBothKinds()
    {
        var data = new TheoryData<AzureClientKind, string>();
        foreach (var kind in new[] { AzureClientKind.ResourceManager, AzureClientKind.KeyVaultCertificates })
        {
            foreach (var name in RefusedNames().Select(row => row.Data))
            {
                data.Add(kind, name);
            }
        }

        return data;
    }

    private static AzureClientFactory CreateFactory(AzureTestHarness harness, Action<AzureClientKind, ClientOptions>? configure = null) =>
        new(AzureSettings.Create(harness.CreateOptions(configure: configure)));

    [Theory]
    [MemberData(nameof(RefusedNamesForBothKinds))]
    public void A_logged_header_name_that_is_not_plain_or_that_is_a_secret_is_refused_when_the_factory_is_built(AzureClientKind kindToBreak, string name)
    {
        using var harness = new AzureTestHarness();

        var exception = Assert.Throws<InvalidOperationException>(() => CreateFactory(harness, (kind, options) =>
        {
            if (kind == kindToBreak)
            {
                options.Diagnostics.LoggedHeaderNames.Add(name);
            }
        }));

        Assert.Contains(kindToBreak.ToString(), exception.Message, StringComparison.Ordinal);
        Assert.Contains("LoggedHeaderNames", exception.Message, StringComparison.Ordinal);
        AssertMessageHoldsOnlyPrintableAscii(exception.Message, name);
    }

    [Theory]
    [MemberData(nameof(RefusedNames))]
    public void A_logged_header_name_that_is_added_after_the_factory_was_built_stops_the_next_vault_client(string name)
    {
        using var harness = new AzureTestHarness();
        CertificateClientOptions? stored = null;
        var factory = CreateFactory(harness, (_, options) => stored ??= options as CertificateClientOptions);
        Assert.NotNull(stored);
        _ = factory.CreateCertificateClient(MainVault);

        stored.Diagnostics.LoggedHeaderNames.Add(name);

        var exception = Assert.Throws<InvalidOperationException>(() => factory.CreateCertificateClient(MainVault));
        Assert.Contains("changed after the scanner or provider was created", exception.Message, StringComparison.Ordinal);
        Assert.Contains("LoggedHeaderNames", exception.Message, StringComparison.Ordinal);
        AssertMessageHoldsOnlyPrintableAscii(exception.Message, name);
        Assert.Empty(harness.Handler.Requests);
    }

    [Fact]
    public void A_refused_name_that_is_printable_is_named_in_the_message_and_one_that_is_not_is_left_out()
    {
        using var harness = new AzureTestHarness();

        var printable = Assert.Throws<InvalidOperationException>(() => CreateFactory(harness, (_, options) => options.Diagnostics.LoggedHeaderNames.Add("AUTHORIZATION")));
        var hidden = Assert.Throws<InvalidOperationException>(() => CreateFactory(harness, (_, options) => options.Diagnostics.LoggedHeaderNames.Add("Author­ization")));

        Assert.Contains("\"AUTHORIZATION\"", printable.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("Author­ization", hidden.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("­", hidden.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("x-ms-request-id")]
    [InlineData("Content-Type")]
    [InlineData("ETag")]
    [InlineData("traceparent")]
    [InlineData("a")]
    [InlineData("Authorization-Extra")]
    [InlineData("X-Authorization")]
    [InlineData("A1!#$%&'*+-.^_`|~")]
    public void A_plain_header_name_is_allowed_for_both_kinds(string name)
    {
        using var harness = new AzureTestHarness();

        var factory = CreateFactory(harness, (_, options) => options.Diagnostics.LoggedHeaderNames.Add(name));

        Assert.NotNull(factory.CreateCertificateClient(MainVault));
    }

    private static void AssertMessageHoldsOnlyPrintableAscii(string message, string name)
    {
        Assert.All(message, c => Assert.InRange(c, ' ', '~'));
        if (name.Any(c => c is < ' ' or > '~'))
        {
            Assert.DoesNotContain(name, message, StringComparison.Ordinal);
        }
    }

    // The point of all this: with the options of the harness and the SDK's own diagnostics at the most verbose level, the token appears nowhere.

    // The control of the next test: a name that the SDK compares loosely does make it log the token, so the listener below can see a leak.
    [Theory]
    [InlineData("Author\u00ADization")]
    [InlineData("Author\u200Bization")]
    [InlineData("Authorization\0")]
    public async Task A_loosely_compared_name_does_make_the_sdk_log_the_token_which_is_why_it_is_refused(string name)
    {
        using var harness = new AzureTestHarness();
        var lines = new ConcurrentQueue<string>();
        using var listener = new AzureEventSourceListener(
            (args, message) => lines.Enqueue(message + " | " + string.Join(" | ", args.Payload ?? [])),
            EventLevel.Verbose);
        var options = new PlainClientOptions { Transport = new HttpClientTransport(harness.HttpClient) };
        options.Retry.MaxRetries = 0;
        options.Diagnostics.LoggedHeaderNames.Add(name);
        var pipeline = HttpPipelineBuilder.Build(options);
        var request = pipeline.CreateRequest();
        request.Method = RequestMethod.Get;
        request.Uri.Reset(new Uri("https://management.azure.com/tenants?api-version=2022-12-01"));
        request.Headers.Add("Authorization", "Bearer fake-token-for-tests");

        using var response = await pipeline.SendRequestAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(200, response.Status);
        Assert.Contains(lines.ToArray(), line => line.Contains("fake-token-for-tests", StringComparison.Ordinal));
    }

    // This test is the baseline, and it is not a test of the header-name check: the options of the harness log no header at all, so it passes whether or not QDay
    // refuses look-alike names. It shows that, with the options QDay allows, the SDK's most verbose diagnostics do not carry the token. The tests that fail without
    // the check are the factory theories above, A_logged_header_name_that_is_not_plain_or_that_is_a_secret_is_refused_when_the_factory_is_built and
    // A_logged_header_name_that_is_added_after_the_factory_was_built_stops_the_next_vault_client. The control that shows the leak is
    // A_loosely_compared_name_does_make_the_sdk_log_the_token_which_is_why_it_is_refused: with a look-alike name the same listener sees the token.
    [Fact]
    public async Task With_the_options_QDay_allows_the_event_source_at_verbose_level_holds_the_token_of_a_request_to_either_service_in_no_captured_line()
    {
        using var harness = new AzureTestHarness();
        var lines = new ConcurrentQueue<string>();
        using var listener = new AzureEventSourceListener(
            (args, message) => lines.Enqueue(message + " | " + string.Join(" | ", args.Payload ?? [])),
            EventLevel.Verbose);
        var scanner = harness.CreateScanner();

        var vaults = await scanner.GetKeyVaultsAsync(CertificateFixtures.SubscriptionId, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken);
        var scan = await scanner.GetVulnerableCertificatesAsync(CertificateFixtures.MainVaultUri, cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(5, vaults.Count);
        Assert.Equal(12, scan.Certificates.Count);
        var captured = lines.ToArray();
        Assert.Contains(captured, line => line.Contains("management.azure.com", StringComparison.Ordinal));
        Assert.Contains(captured, line => line.Contains("kv-qday-main.vault.azure.net", StringComparison.Ordinal));
        Assert.DoesNotContain(captured, line => line.Contains("fake-token-for-tests", StringComparison.Ordinal));
        Assert.DoesNotContain(captured, line => line.Contains("Bearer", StringComparison.OrdinalIgnoreCase) && line.Contains("Authorization", StringComparison.OrdinalIgnoreCase) && line.Contains("fake-token", StringComparison.Ordinal));
    }
}

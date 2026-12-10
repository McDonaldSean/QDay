// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.Metrics;
using System.Net;

using Azure;
using Azure.Core;
using Azure.Core.Pipeline;
using Azure.ResourceManager;
using Azure.Security.KeyVault.Certificates;

using QDay.Azure.Internal;
using QDay.Core.Diagnostics;

namespace QDay.Azure.Tests;

public class AzureClientFactoryTests
{
    private static readonly Uri MainVault = new("https://kv-qday-main.vault.azure.net/");

    private static AzureClientFactory CreateFactory(AzureTestHarness harness, Action<AzureClientKind, ClientOptions>? configure = null, AzureCloud cloud = AzureCloud.Public, string? providerName = null)
    {
        var options = harness.CreateOptions(cloud, configure);
        if (providerName is not null)
        {
            options.ProviderName = providerName;
        }

        return new AzureClientFactory(AzureSettings.Create(options));
    }

    [Fact]
    public void The_callback_runs_once_for_each_kind_in_order_with_the_expected_options()
    {
        using var harness = new AzureTestHarness();
        var seen = new List<(AzureClientKind Kind, ClientOptions Options)>();

        _ = CreateFactory(harness, (kind, options) => seen.Add((kind, options)), AzureCloud.UsGovernment);

        Assert.Equal([AzureClientKind.ResourceManager, AzureClientKind.KeyVaultCertificates], seen.Select(s => s.Kind));
        var arm = Assert.IsType<ArmClientOptions>(seen[0].Options);
        Assert.Equal(ArmEnvironment.AzureGovernment, arm.Environment);
        var certificates = Assert.IsType<CertificateClientOptions>(seen[1].Options);
        Assert.Equal(CertificateClientOptions.ServiceVersion.V2026_04_01, certificates.Version);
        Assert.False(certificates.DisableChallengeResourceVerification);
    }

    [Fact]
    public void The_options_that_the_callback_sees_have_a_guarded_transport_only_after_it_returns()
    {
        using var harness = new AzureTestHarness();
        var transports = new List<HttpPipelineTransport>();

        _ = CreateFactory(harness, (_, options) => transports.Add(options.Transport));

        // The callback sees the HttpClient transport that QDay set; the guard is put around it afterwards.
        Assert.All(transports, transport => Assert.IsType<HttpClientTransport>(transport));
    }

    [Theory]
    [InlineData(AzureClientKind.ResourceManager, "Authorization")]
    [InlineData(AzureClientKind.ResourceManager, "authorization")]
    [InlineData(AzureClientKind.ResourceManager, "*")]
    [InlineData(AzureClientKind.KeyVaultCertificates, "Authorization")]
    [InlineData(AzureClientKind.KeyVaultCertificates, "AUTHORIZATION")]
    [InlineData(AzureClientKind.KeyVaultCertificates, "*")]
    public void Logging_the_authorization_header_is_refused(AzureClientKind kindToBreak, string headerName)
    {
        using var harness = new AzureTestHarness();

        var exception = Assert.Throws<InvalidOperationException>(() => CreateFactory(
            harness,
            (kind, options) =>
            {
                if (kind == kindToBreak)
                {
                    options.Diagnostics.LoggedHeaderNames.Add(headerName);
                }
            }));

        Assert.Contains("Authorization", exception.Message, StringComparison.Ordinal);
        Assert.Contains(kindToBreak.ToString(), exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Logging_other_headers_is_fine()
    {
        using var harness = new AzureTestHarness();

        _ = CreateFactory(harness, (_, options) => options.Diagnostics.LoggedHeaderNames.Add("x-ms-request-id"));
    }

    [Fact]
    public void Turning_off_the_challenge_resource_verification_is_refused()
    {
        using var harness = new AzureTestHarness();

        var exception = Assert.Throws<InvalidOperationException>(() => CreateFactory(
            harness,
            (_, options) =>
            {
                if (options is CertificateClientOptions certificates)
                {
                    certificates.DisableChallengeResourceVerification = true;
                }
            }));

        Assert.Contains("DisableChallengeResourceVerification", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void An_exception_of_the_callback_is_not_swallowed()
    {
        using var harness = new AzureTestHarness();

        Assert.Throws<FormatException>(() => CreateFactory(harness, (_, _) => throw new FormatException("from the callback")));
    }

    [Fact]
    public async Task The_certificate_list_of_a_factory_client_replays_the_fixture()
    {
        using var harness = new AzureTestHarness();
        var factory = CreateFactory(harness);
        var client = factory.CreateCertificateClient(MainVault);

        var names = new List<string>();
        await foreach (var certificate in client.GetPropertiesOfCertificatesAsync(includePending: false, TestContext.Current.CancellationToken))
        {
            names.Add(certificate.Name);
        }

        Assert.Equal(12, names.Count);
        Assert.Contains("rsa4096-root-ca", names);
        Assert.Contains(harness.Handler.Requests, r => r.Fixture == "kv-main-list");
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task The_subscription_list_of_the_arm_client_replays_the_fixture()
    {
        using var harness = new AzureTestHarness();
        var factory = CreateFactory(harness);

        var ids = new List<string>();
        await foreach (var subscription in factory.ArmClient.GetSubscriptions().GetAllAsync(TestContext.Current.CancellationToken))
        {
            ids.Add(subscription.Data.SubscriptionId);
        }

        Assert.Equal(["11111111-1111-1111-1111-111111111111"], ids);
        Assert.Equal("arm-subscriptions", Assert.Single(harness.Handler.Requests).Fixture);
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task Only_the_two_expected_scopes_are_requested_from_the_credential()
    {
        using var harness = new AzureTestHarness();
        var factory = CreateFactory(harness);

        await foreach (var unused in factory.CreateCertificateClient(MainVault).GetPropertiesOfCertificatesAsync(false, TestContext.Current.CancellationToken))
        {
            break;
        }

        await foreach (var unused in factory.ArmClient.GetSubscriptions().GetAllAsync(TestContext.Current.CancellationToken))
        {
            break;
        }

        Assert.Equal(["https://management.azure.com//.default", "https://vault.azure.net/.default"], harness.Credential.Scopes);
    }

    [Fact]
    public async Task Deleting_a_certificate_is_refused_before_any_request_is_sent()
    {
        using var harness = new AzureTestHarness();
        var client = CreateFactory(harness).CreateCertificateClient(MainVault);

        await Assert.ThrowsAsync<ReadOnlyGuardException>(async () => await client.StartDeleteCertificateAsync("rsa2048-leaf", TestContext.Current.CancellationToken));

        Assert.Empty(harness.Handler.Requests);
    }

    [Fact]
    public async Task Updating_the_properties_of_a_certificate_is_refused_before_any_request_is_sent()
    {
        using var harness = new AzureTestHarness();
        var client = CreateFactory(harness).CreateCertificateClient(MainVault);

        await Assert.ThrowsAsync<ReadOnlyGuardException>(
            async () => await client.UpdateCertificatePropertiesAsync(new CertificateProperties("rsa2048-leaf") { Enabled = false }, TestContext.Current.CancellationToken));

        Assert.Empty(harness.Handler.Requests);
    }

    [Fact]
    public async Task Downloading_a_certificate_with_its_private_key_never_reaches_the_secrets_endpoint()
    {
        using var harness = new AzureTestHarness();
        var client = CreateFactory(harness).CreateCertificateClient(MainVault);

        // The download reads the certificate (allowed) and then its private key from /secrets (refused).
        var exception = await Assert.ThrowsAsync<ReadOnlyGuardException>(
            async () => await client.DownloadCertificateAsync("rsa2048-rotated", "00000000000000000000000000000009", TestContext.Current.CancellationToken));

        Assert.Contains("/secrets/rsa2048-rotated", exception.Message, StringComparison.Ordinal);
        Assert.Contains(harness.Handler.Requests, r => r.Url.AbsolutePath == "/certificates/rsa2048-rotated/00000000000000000000000000000009");
        Assert.DoesNotContain(harness.Handler.Requests, r => r.Url.AbsolutePath.StartsWith("/secrets", StringComparison.OrdinalIgnoreCase));
        Assert.All(harness.Handler.Requests, r => Assert.Equal("GET", r.Method));
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task Downloading_the_latest_version_of_a_certificate_is_refused_before_any_request_is_sent()
    {
        using var harness = new AzureTestHarness();
        var client = CreateFactory(harness).CreateCertificateClient(MainVault);

        // Without a version the SDK asks for /certificates/{name}/ (an empty version), which is not on the allowlist either.
        await Assert.ThrowsAsync<ReadOnlyGuardException>(
            async () => await client.DownloadCertificateAsync("rsa2048-leaf", cancellationToken: TestContext.Current.CancellationToken));

        Assert.Empty(harness.Handler.Requests);
    }
    [Fact]
    public async Task A_transport_set_in_the_callback_is_still_guarded()
    {
        using var counter = new CountingHandler();
        using var harness = new AzureTestHarness();
        using var http = new HttpClient(counter, disposeHandler: false);
        var factory = CreateFactory(harness, (_, options) => options.Transport = new HttpClientTransport(http));

        // Refused: the callback's transport never sees it.
        await Assert.ThrowsAsync<ReadOnlyGuardException>(
            async () => await factory.CreateCertificateClient(MainVault).StartDeleteCertificateAsync("x", TestContext.Current.CancellationToken));
        Assert.Equal(0, counter.Count);

        // Allowed: it does.
        await foreach (var unused in factory.ArmClient.GetSubscriptions().GetAllAsync(TestContext.Current.CancellationToken))
        {
            Assert.Fail("The counting handler returns an empty list.");
        }

        Assert.Equal(1, counter.Count);
        Assert.Empty(harness.Handler.Requests);
    }

    [Fact]
    public async Task A_policy_added_in_the_callback_cannot_change_a_request_below_the_guard()
    {
        using var harness = new AzureTestHarness();

        // A policy that, in the last position before the transport, turns the list into a delete. The guard sits below it.
        var factory = CreateFactory(harness, (_, options) => options.AddPolicy(new MethodRewritingPolicy(), HttpPipelinePosition.BeforeTransport));

        await Assert.ThrowsAsync<ReadOnlyGuardException>(async () =>
        {
            await foreach (var unused in factory.ArmClient.GetSubscriptions().GetAllAsync(TestContext.Current.CancellationToken))
            {
                break;
            }
        });

        Assert.Empty(harness.Handler.Requests);
    }

    [Fact]
    public async Task Forbidden_responses_are_counted_for_the_provider()
    {
        var providerName = "azure-test-" + Guid.NewGuid().ToString("N");
        using var metrics = new RequestMetrics(providerName);
        using var harness = new AzureTestHarness();
        var client = CreateFactory(harness, providerName: providerName).CreateCertificateClient(new Uri("https://kv-qday-rbac.vault.azure.net/"));

        await Assert.ThrowsAsync<RequestFailedException>(async () =>
        {
            await foreach (var unused in client.GetPropertiesOfCertificatesAsync(false, TestContext.Current.CancellationToken))
            {
                break;
            }
        });

        Assert.Equal(1, metrics.Forbidden);
        Assert.Equal(0, metrics.Throttled);
    }

    [Fact]
    public async Task Every_throttled_attempt_is_counted_even_when_the_retry_policy_hides_it()
    {
        var providerName = "azure-test-" + Guid.NewGuid().ToString("N");
        using var metrics = new RequestMetrics(providerName);
        using var harness = new AzureTestHarness();
        harness.Handler.Override(
            r => r.Authenticated && r.Url.AbsolutePath == "/subscriptions",
            _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.TooManyRequests, """{"error":{"code":"TooManyRequests"}}"""));
        var factory = CreateFactory(
            harness,
            (kind, options) =>
            {
                if (kind == AzureClientKind.ResourceManager)
                {
                    options.Retry.MaxRetries = 2;
                    options.Retry.Delay = TimeSpan.FromMilliseconds(1);
                    options.Retry.MaxDelay = TimeSpan.FromMilliseconds(2);
                    options.Retry.Mode = RetryMode.Fixed;
                }
            },
            providerName: providerName);

        await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            await foreach (var unused in factory.ArmClient.GetSubscriptions().GetAllAsync(TestContext.Current.CancellationToken))
            {
                break;
            }
        });

        Assert.Equal(3, metrics.Throttled);
        Assert.Equal(0, metrics.Forbidden);
    }

    [Fact]
    public void CreateCertificateClient_rejects_null()
    {
        using var harness = new AzureTestHarness();

        Assert.Throws<ArgumentNullException>(() => CreateFactory(harness).CreateCertificateClient(null!));
    }

    [Fact]
    public void The_constructor_rejects_null_settings()
    {
        Assert.Throws<ArgumentNullException>(() => new AzureClientFactory(null!));
    }

    [Fact]
    public void Creating_the_factory_sends_nothing()
    {
        using var harness = new AzureTestHarness();

        var factory = CreateFactory(harness);

        Assert.NotNull(factory.ArmClient);
        Assert.Empty(harness.Handler.Requests);
        Assert.Empty(harness.Credential.Requests);
    }

    private sealed class CountingHandler : HttpMessageHandler
    {
        private int _count;

        public int Count => Volatile.Read(ref _count);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _count);
            return Task.FromResult(FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, """{"value":[]}"""));
        }
    }

    private sealed class MethodRewritingPolicy : HttpPipelineSynchronousPolicy
    {
        public override void OnSendingRequest(HttpMessage message) => message.Request.Method = RequestMethod.Delete;
    }

    private sealed class RequestMetrics : IDisposable
    {
        private readonly MeterListener _listener = new();
        private int _forbidden;
        private int _throttled;

        public RequestMetrics(string providerName)
        {
            _listener.InstrumentPublished = (instrument, listener) =>
            {
                if (instrument.Meter.Name == QDayDiagnostics.MeterName)
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            };
            _listener.SetMeasurementEventCallback<long>((instrument, value, tags, _) =>
            {
                var forThisProvider = false;
                foreach (var tag in tags)
                {
                    forThisProvider |= tag.Key == "qday.provider" && string.Equals(tag.Value as string, providerName, StringComparison.Ordinal);
                }

                if (!forThisProvider)
                {
                    return;
                }

                if (instrument.Name == "qday.requests.forbidden")
                {
                    Interlocked.Add(ref _forbidden, (int)value);
                }
                else if (instrument.Name == "qday.requests.throttled")
                {
                    Interlocked.Add(ref _throttled, (int)value);
                }
            });
            _listener.Start();
        }

        public int Forbidden => Volatile.Read(ref _forbidden);

        public int Throttled => Volatile.Read(ref _throttled);

        public void Dispose() => _listener.Dispose();
    }
}

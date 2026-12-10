// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Core;

using Microsoft.Extensions.Logging;

using QDay.Azure.Internal;
using QDay.Core.Scoring;

namespace QDay.Azure.Tests;

/// <summary>
/// Owns one replay handler and one fake credential and creates options wired to them, so that nothing a test builds can reach the network.
/// Later parts of the provider add methods that create a scanner or provider and run it.
/// </summary>
internal sealed class AzureTestHarness : IDisposable
{
    private readonly HttpClient _httpClient;

    public AzureTestHarness()
    {
        Handler = new FixtureReplayHandler();
        Credential = new FakeCredential();
        _httpClient = new HttpClient(Handler, disposeHandler: false);
    }

    public FixtureReplayHandler Handler { get; }

    public FakeCredential Credential { get; }

    public HttpClient HttpClient => _httpClient;

    /// <summary>
    /// Creates options that use the fake credential and the replay handler and that do not retry.
    /// </summary>
    /// <param name="cloud">The cloud.</param>
    /// <param name="configure">An optional callback that runs after the harness has set the retries to none, for example to add a policy.</param>
    /// <returns>The options.</returns>
    public AzureScanOptions CreateOptions(AzureCloud cloud = AzureCloud.Public, Action<AzureClientKind, ClientOptions>? configure = null) => new()
    {
        Cloud = cloud,
        Credential = Credential,
        HttpClient = _httpClient,
        ConfigureClientOptions = (kind, options) =>
        {
            options.Retry.MaxRetries = 0;
            configure?.Invoke(kind, options);
        },
    };

    /// <summary>
    /// Creates a scanner that uses the fake credential and the replay handler, does not retry, and scores with a clock fixed at 2027-01-01T00:00:00Z.
    /// </summary>
    /// <param name="cloud">The cloud.</param>
    /// <param name="configure">An optional callback for the client options, which runs after the harness has set the retries to none.</param>
    /// <param name="clock">The clock the scores use; 2027-01-01T00:00:00Z when null.</param>
    /// <param name="loggerFactory">An optional logger factory, to capture the log lines.</param>
    /// <param name="configureOptions">An optional callback that changes the options, for example the Resource Graph page size.</param>
    /// <returns>The scanner.</returns>
    public AzureKeyVaultScanner CreateScanner(
        AzureCloud cloud = AzureCloud.Public,
        Action<AzureClientKind, ClientOptions>? configure = null,
        TimeProvider? clock = null,
        ILoggerFactory? loggerFactory = null,
        Action<AzureScanOptions>? configureOptions = null)
    {
        var options = CreateOptions(cloud, configure);
        configureOptions?.Invoke(options);
        return new AzureKeyVaultScanner(options, new FindingEvaluator(timeProvider: clock ?? FixedTimeProvider.Start2027), loggerFactory);
    }

    /// <summary>Creates the guarded clients of the options the harness builds, for tests of the internal parts.</summary>
    /// <param name="configureOptions">An optional callback that changes the options.</param>
    /// <returns>The client factory.</returns>
    public AzureClientFactory CreateClients(Action<AzureScanOptions>? configureOptions = null)
    {
        var options = CreateOptions();
        configureOptions?.Invoke(options);
        return new AzureClientFactory(AzureSettings.Create(options));
    }

    /// <summary>Fails when a request matched no fixture, alias or override.</summary>
    public void AssertNoUnmatched() => Assert.Empty(Handler.Unmatched);

    public void Dispose()
    {
        _httpClient.Dispose();
        Handler.Dispose();
    }
}

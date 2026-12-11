// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Core;
using Azure.ResourceManager;

using Microsoft.Extensions.Logging;

using QDay.Azure.Internal;
using QDay.Core.Model;
using QDay.Core.Scanning;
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
    /// <param name="environment">The environment; the public cloud when null. A custom environment also needs <c>KeyVaultDnsSuffix</c>, which a callback of <c>configureOptions</c> sets.</param>
    /// <param name="configure">An optional callback that runs after the harness has set the retries to none, for example to add a policy.</param>
    /// <returns>The options.</returns>
    public AzureScanOptions CreateOptions(ArmEnvironment? environment = null, Action<AzureClientKind, ClientOptions>? configure = null) => new()
    {
        ArmEnvironment = environment ?? ArmEnvironment.AzurePublicCloud,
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
    /// <param name="environment">The environment; the public cloud when null. A custom environment also needs <c>KeyVaultDnsSuffix</c>, which a callback of <c>configureOptions</c> sets.</param>
    /// <param name="configure">An optional callback for the client options, which runs after the harness has set the retries to none.</param>
    /// <param name="clock">The clock the scores use; 2027-01-01T00:00:00Z when null.</param>
    /// <param name="loggerFactory">An optional logger factory, to capture the log lines.</param>
    /// <param name="configureOptions">An optional callback that changes the options, for example the Resource Graph page size.</param>
    /// <returns>The scanner.</returns>
    public AzureKeyVaultScanner CreateScanner(
        ArmEnvironment? environment = null,
        Action<AzureClientKind, ClientOptions>? configure = null,
        TimeProvider? clock = null,
        ILoggerFactory? loggerFactory = null,
        Action<AzureScanOptions>? configureOptions = null)
    {
        var options = CreateOptions(environment, configure);
        configureOptions?.Invoke(options);
        return new AzureKeyVaultScanner(options, new FindingEvaluator(timeProvider: clock ?? FixedTimeProvider.Start2027), loggerFactory);
    }

    /// <summary>Creates a provider that uses the fake credential and the replay handler and does not retry.</summary>
    /// <param name="environment">The environment; the public cloud when null. A custom environment also needs <c>KeyVaultDnsSuffix</c>, which a callback of <c>configureOptions</c> sets.</param>
    /// <param name="configure">An optional callback for the client options, which runs after the harness has set the retries to none.</param>
    /// <param name="configureOptions">An optional callback that changes the options, for example the targets.</param>
    /// <returns>The provider.</returns>
    public AzureScanProvider CreateProvider(
        ArmEnvironment? environment = null,
        Action<AzureClientKind, ClientOptions>? configure = null,
        Action<AzureScanOptions>? configureOptions = null)
    {
        var options = CreateOptions(environment, configure);
        configureOptions?.Invoke(options);
        return new AzureScanProvider(options);
    }

    /// <summary>
    /// Runs a <see cref="ScanEngine"/> over the provider (or the providers) and fails the test when a request matched no fixture, alias or override.
    /// The clock is fixed at 2027-01-01T00:00:00Z unless a test gives another.
    /// </summary>
    /// <param name="providers">The providers.</param>
    /// <param name="clock">The clock of the engine; 2027-01-01T00:00:00Z when null.</param>
    /// <param name="loggerFactory">An optional logger factory, to capture the log lines.</param>
    /// <param name="cancellationToken">Cancels the run.</param>
    /// <returns>The result.</returns>
    public async Task<ScanResult> RunAsync(IEnumerable<ScanProvider> providers, TimeProvider? clock = null, ILoggerFactory? loggerFactory = null, CancellationToken cancellationToken = default)
    {
        var engine = new ScanEngine(providers, new ScanEngineOptions { TimeProvider = clock ?? FixedTimeProvider.Start2027 }, loggerFactory);
        var result = await engine.RunAsync(null, cancellationToken);
        AssertNoUnmatched();
        return result;
    }

    /// <summary>Runs a <see cref="ScanEngine"/> over one provider; see <see cref="RunAsync(IEnumerable{ScanProvider}, TimeProvider?, ILoggerFactory?, CancellationToken)"/>.</summary>
    /// <param name="provider">The provider.</param>
    /// <param name="clock">The clock of the engine; 2027-01-01T00:00:00Z when null.</param>
    /// <param name="loggerFactory">An optional logger factory, to capture the log lines.</param>
    /// <param name="cancellationToken">Cancels the run.</param>
    /// <returns>The result.</returns>
    public Task<ScanResult> RunAsync(ScanProvider provider, TimeProvider? clock = null, ILoggerFactory? loggerFactory = null, CancellationToken cancellationToken = default) =>
        RunAsync([provider], clock, loggerFactory, cancellationToken);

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

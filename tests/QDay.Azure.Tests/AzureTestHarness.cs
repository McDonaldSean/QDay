// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Core;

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

    /// <summary>Fails when a request matched no fixture, alias or override.</summary>
    public void AssertNoUnmatched() => Assert.Empty(Handler.Unmatched);

    public void Dispose()
    {
        _httpClient.Dispose();
        Handler.Dispose();
    }
}

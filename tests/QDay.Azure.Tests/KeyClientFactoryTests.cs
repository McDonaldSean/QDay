// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net;

using Azure.Core;
using Azure.Core.Pipeline;
using Azure.Security.KeyVault.Keys;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>The key client of the factory: the same walls as the certificate client, and the SDK's own request forms that the guard has to know.</summary>
public class KeyClientFactoryTests
{
    private static readonly Uri MainVault = new("https://kv-qday-main.vault.azure.net/");

    private static AzureClientFactory CreateFactory(AzureTestHarness harness, Action<AzureClientKind, ClientOptions>? configure = null) =>
        new(AzureSettings.Create(harness.CreateOptions(null, configure)));

    private static async Task<List<string>> ListNamesAsync(KeyClient client)
    {
        var names = new List<string>();
        await foreach (var key in client.GetPropertiesOfKeysAsync(TestContext.Current.CancellationToken))
        {
            names.Add(key.Name);
        }

        return names;
    }

    [Fact]
    public async Task The_key_list_replays_the_fixture_with_all_nineteen_names_and_tells_the_managed_ones()
    {
        using var harness = new AzureTestHarness();
        var client = CreateFactory(harness).CreateKeyClient(MainVault);

        var managed = new List<string>();
        var all = new List<string>();
        await foreach (var key in client.GetPropertiesOfKeysAsync(TestContext.Current.CancellationToken))
        {
            all.Add(key.Name);
            if (key.Managed)
            {
                managed.Add(key.Name);
            }
        }

        Assert.Equal(19, all.Count);
        Assert.Equal(12, managed.Count);
        Assert.Equal(KeyFixtures.ManagedNames().Order(StringComparer.Ordinal), managed.Order(StringComparer.Ordinal));
        Assert.Contains(harness.Handler.Requests, request => request.Fixture == "kv-main-keys-list");
        harness.AssertNoUnmatched();
    }

    // The path forms that the SDK sends and that the guard allows: the first page of the list as /keys/ and one key as /keys/{name}/ (an empty version).
    [Fact]
    public async Task The_sdk_asks_for_the_list_as_keys_with_a_slash_and_for_one_key_as_keys_name_with_a_slash()
    {
        using var harness = new AzureTestHarness();
        var client = CreateFactory(harness).CreateKeyClient(MainVault);

        _ = await ListNamesAsync(client);
        var key = await client.GetKeyAsync("key-rsa2048-wrap", cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal("key-rsa2048-wrap", key.Value.Name);
        var sent = harness.Handler.Requests.Where(request => request.Authenticated).Select(request => request.Url.PathAndQuery).ToArray();
        Assert.Contains("/keys/?api-version=2026-04-01", sent);
        Assert.Contains("/keys/key-rsa2048-wrap/?api-version=2026-04-01", sent);
        Assert.All(harness.Handler.Requests, request => Assert.Equal("GET", request.Method));
        Assert.All(harness.Handler.Requests, request => Assert.Equal("kv-qday-main.vault.azure.net", request.Url.IdnHost));
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task The_text_of_the_key_type_the_curve_and_the_operations_is_what_the_service_wrote()
    {
        using var harness = new AzureTestHarness();
        var client = CreateFactory(harness).CreateKeyClient(MainVault);

        var rsa = (await client.GetKeyAsync("key-rsa4096-all", cancellationToken: TestContext.Current.CancellationToken)).Value;
        var curve = (await client.GetKeyAsync("key-ec-p256k-sign", cancellationToken: TestContext.Current.CancellationToken)).Value;

        Assert.Equal("RSA", rsa.Key.KeyType.ToString());
        Assert.Equal(KeyFixtures.Operations("key-rsa4096-all").Order(StringComparer.Ordinal), rsa.Key.KeyOps.Select(operation => operation.ToString()).Order(StringComparer.Ordinal));
        Assert.Contains("wrapKey", rsa.Key.KeyOps.Select(operation => operation.ToString()));
        Assert.Equal("EC", curve.Key.KeyType.ToString());
        Assert.Equal("P-256K", curve.Key.CurveName?.ToString());
    }

    [Fact]
    public async Task Only_the_vault_scope_is_requested_from_the_credential_for_keys()
    {
        using var harness = new AzureTestHarness();
        var client = CreateFactory(harness).CreateKeyClient(MainVault);

        _ = await ListNamesAsync(client);

        Assert.Equal(["https://vault.azure.net/.default"], harness.Credential.Scopes);
    }

    [Fact]
    public async Task Deleting_a_key_is_refused_before_any_request_is_sent()
    {
        using var harness = new AzureTestHarness();
        var client = CreateFactory(harness).CreateKeyClient(MainVault);

        await Assert.ThrowsAsync<ReadOnlyGuardException>(async () => await client.StartDeleteKeyAsync("key-rsa2048-wrap", TestContext.Current.CancellationToken));

        Assert.Empty(harness.Handler.Requests);
    }

    [Fact]
    public async Task Creating_updating_rotating_and_backing_up_a_key_are_refused_before_any_request_is_sent()
    {
        using var harness = new AzureTestHarness();
        var client = CreateFactory(harness).CreateKeyClient(MainVault);

        await Assert.ThrowsAsync<ReadOnlyGuardException>(async () => await client.CreateKeyAsync("key-new", KeyType.Rsa, cancellationToken: TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<ReadOnlyGuardException>(async () => await client.UpdateKeyPropertiesAsync(new KeyProperties("key-rsa2048-wrap") { Enabled = false }, cancellationToken: TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<ReadOnlyGuardException>(async () => await client.RotateKeyAsync("key-rsa2048-wrap", TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<ReadOnlyGuardException>(async () => await client.BackupKeyAsync("key-rsa2048-wrap", TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<ReadOnlyGuardException>(async () => await client.GetKeyRotationPolicyAsync("key-rsa2048-wrap", TestContext.Current.CancellationToken));

        Assert.Empty(harness.Handler.Requests);
    }

    [Fact]
    public async Task Reading_the_versions_or_one_version_of_a_key_is_refused_before_any_request_is_sent()
    {
        using var harness = new AzureTestHarness();
        var client = CreateFactory(harness).CreateKeyClient(MainVault);

        await Assert.ThrowsAsync<ReadOnlyGuardException>(async () => await ListVersionsAsync(client));
        await Assert.ThrowsAsync<ReadOnlyGuardException>(async () => await client.GetKeyAsync("key-rsa2048-wrap", "00000000000000000000000000000001", TestContext.Current.CancellationToken));

        Assert.Empty(harness.Handler.Requests);
    }

    private static async Task ListVersionsAsync(KeyClient client)
    {
        await foreach (var unused in client.GetPropertiesOfKeyVersionsAsync("key-rsa2048-wrap", TestContext.Current.CancellationToken))
        {
            Assert.Fail("A list of versions must never be sent.");
        }
    }

    [Fact]
    public async Task A_transport_set_in_the_callback_is_still_guarded_for_keys()
    {
        using var counter = new CountingHandler();
        using var harness = new AzureTestHarness();
        using var http = new HttpClient(counter, disposeHandler: false);
        var factory = CreateFactory(harness, (_, options) => options.Transport = new HttpClientTransport(http));

        await Assert.ThrowsAsync<ReadOnlyGuardException>(async () => await factory.CreateKeyClient(MainVault).StartDeleteKeyAsync("x", TestContext.Current.CancellationToken));

        Assert.Equal(0, counter.Count);
    }

    [Fact]
    public async Task A_transport_set_on_the_retained_key_options_after_the_factory_was_built_is_ignored_and_between_two_calls_the_options_send_nothing()
    {
        using var harness = new AzureTestHarness();
        KeyClientOptions? stored = null;
        var factory = CreateFactory(harness, (_, options) => stored ??= options as KeyClientOptions);
        Assert.NotNull(stored);
        _ = factory.CreateKeyClient(MainVault);

        // What a client that is built straight from the retained options would send: nothing.
        var direct = new KeyClient(MainVault, harness.Credential, stored);

        await Assert.ThrowsAsync<ReadOnlyGuardException>(async () => await ListNamesAsync(direct));
        Assert.Empty(harness.Handler.Requests);

        // A normal list through a new client still goes through the original transport.
        Assert.Equal(19, (await ListNamesAsync(factory.CreateKeyClient(MainVault))).Count);
    }

    [Fact]
    public void Turning_off_the_challenge_resource_verification_after_the_factory_was_built_stops_the_next_key_client()
    {
        using var harness = new AzureTestHarness();
        KeyClientOptions? stored = null;
        var factory = CreateFactory(harness, (_, options) => stored ??= options as KeyClientOptions);
        Assert.NotNull(stored);
        _ = factory.CreateKeyClient(MainVault);

        stored.DisableChallengeResourceVerification = true;

        var exception = Assert.Throws<InvalidOperationException>(() => factory.CreateKeyClient(MainVault));
        Assert.Contains("changed after the scanner or provider was created", exception.Message, StringComparison.Ordinal);
        Assert.Empty(harness.Handler.Requests);
    }

    [Fact]
    public void The_key_client_is_given_a_vault_uri_of_the_environment_only()
    {
        using var harness = new AzureTestHarness();
        var factory = CreateFactory(harness);

        Assert.Throws<ArgumentNullException>(() => factory.CreateKeyClient(null!));
        Assert.Throws<ArgumentException>(() => factory.CreateKeyClient(new Uri("https://kv-qday-main.vault.azure.cn/")));
        Assert.Throws<ArgumentException>(() => factory.CreateKeyClient(new Uri("https://evil.example/")));
    }

    [Fact]
    public void A_token_request_of_the_key_client_for_another_service_is_refused_and_the_refusal_names_the_key_client()
    {
        var inner = new FakeCredential();
        var wrapper = AzureClientFactory.CreateKeyVaultCredential(inner, ResolvedEnvironment.Public, AzureClientKind.KeyVaultKeys);
        var request = new TokenRequestContext(["https://management.azure.com/.default"]);

        var refusal = Assert.Throws<ReadOnlyGuardException>(() => wrapper.GetToken(request, TestContext.Current.CancellationToken));

        Assert.Contains("KeyVaultKeys client", refusal.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("KeyVaultCertificates", refusal.Message, StringComparison.Ordinal);
        Assert.Empty(inner.Requests);
    }

    // The wrapper of each kind is tested by itself. This is the wiring: which wrapper the factory really builds for which kind of client. It is asked
    // directly, because a client cannot be made to ask for another scope: the SDK refuses a challenge that names another service before it asks.
    [Theory]
    [InlineData(AzureClientKind.ResourceManager)]
    [InlineData(AzureClientKind.KeyVaultCertificates)]
    [InlineData(AzureClientKind.KeyVaultKeys)]
    public void The_credential_the_factory_builds_for_a_kind_of_client_gives_a_token_for_its_own_service_only(AzureClientKind kind)
    {
        using var harness = new AzureTestHarness();
        var environment = ResolvedEnvironment.Public;
        var credential = CreateFactory(harness).CredentialOf(kind);
        IReadOnlyList<string> own = kind == AzureClientKind.ResourceManager ? [environment.ResourceManagerScope] : environment.KeyVaultScopes;
        IReadOnlyList<string> foreign = kind == AzureClientKind.ResourceManager ? environment.KeyVaultScopes : [environment.ResourceManagerScope];

        foreach (var scope in foreign)
        {
            var refusal = Assert.Throws<ReadOnlyGuardException>(() => credential.GetToken(new TokenRequestContext([scope]), TestContext.Current.CancellationToken));
            Assert.Contains(kind + " client", refusal.Message, StringComparison.Ordinal);
        }

        Assert.Empty(harness.Credential.Requests);

        foreach (var scope in own)
        {
            credential.GetToken(new TokenRequestContext([scope]), TestContext.Current.CancellationToken);
        }

        Assert.NotEmpty(harness.Credential.Requests);
        Assert.All(harness.Credential.Requests, request => Assert.Contains(Assert.Single(request.Scopes), own));
    }

    [Fact]
    public void There_is_no_credential_for_a_kind_of_client_that_does_not_exist()
    {
        using var harness = new AzureTestHarness();
        var factory = CreateFactory(harness);

        Assert.Throws<ArgumentOutOfRangeException>(() => factory.CredentialOf((AzureClientKind)99));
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
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net;

using Azure.Core;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>
/// Section 17.6: a client can only ask the credential for a token of its own service. A vault's challenge decides the scope the Key Vault client asks for,
/// so the wrapper of the credential is what stops a challenge from getting a token for anything else.
/// </summary>
public class AudienceCheckedCredentialTests
{
    private const string VaultScope = "https://vault.azure.net/.default";
    private const string ArmScope = "https://management.azure.com//.default";
    private const string Tenant = "22222222-2222-2222-2222-222222222222";

    // 1. The wrapper itself.

    private static AudienceCheckedCredential Wrap(FakeCredential inner, params string[] allowed) => new(inner, "KeyVaultCertificates", allowed);

    private static TokenRequestContext ContextOf(params string[] scopes) => new(scopes, "parent-request-id", "claims-text", "tenant-id-text", isCaeEnabled: true);

    [Fact]
    public async Task An_allowed_scope_is_passed_on_unchanged_with_tenant_and_claims_by_both_methods()
    {
        var inner = new FakeCredential();
        var wrapper = Wrap(inner, VaultScope, "https://vault.azure.net//.default");
        var context = ContextOf(VaultScope);

        var sync = wrapper.GetToken(context, TestContext.Current.CancellationToken);
        var async = await wrapper.GetTokenAsync(context, TestContext.Current.CancellationToken);

        Assert.Equal("fake-token-for-tests", sync.Token);
        Assert.Equal("fake-token-for-tests", async.Token);
        Assert.Equal(2, inner.Requests.Count);
        Assert.All(inner.Requests, seen =>
        {
            Assert.Equal([VaultScope], seen.Scopes);
            Assert.Equal("parent-request-id", seen.ParentRequestId);
            Assert.Equal("claims-text", seen.Claims);
            Assert.Equal("tenant-id-text", seen.TenantId);
            Assert.True(seen.IsCaeEnabled);
        });
    }

    [Fact]
    public async Task Each_of_several_allowed_scopes_passes()
    {
        var inner = new FakeCredential();
        var wrapper = Wrap(inner, VaultScope, "https://vault.azure.net//.default");

        _ = await wrapper.GetTokenAsync(new TokenRequestContext([VaultScope]), TestContext.Current.CancellationToken);
        _ = wrapper.GetToken(new TokenRequestContext(["https://vault.azure.net//.default"]), TestContext.Current.CancellationToken);

        Assert.Equal([VaultScope, "https://vault.azure.net//.default"], inner.Requests.Select(seen => Assert.Single(seen.Scopes)));
    }

    private static readonly string[][] Refused =
    [
        [VaultScope, "https://management.azure.com/.default"],
        ["https://management.azure.com/.default", VaultScope],
        [VaultScope, VaultScope],
        [],
        ["https://azure.net/.default"],
        ["https://management.azure.com//.default"],
        ["https://VAULT.azure.net/.default"],
        ["https://vault.azure.net/.DEFAULT"],
        ["HTTPS://vault.azure.net/.default"],
        ["https://vault.azure.net/.default "],
        [" https://vault.azure.net/.default"],
        ["https://vault.azure.net/.default\0"],
        ["https://vault.azure.net"],
        ["vault.azure.net/.default"],
        [string.Empty],
        ["https://evil.vault.azure.net/.default"],
    ];

    public static TheoryData<int> RefusedScopes()
    {
        var data = new TheoryData<int>();
        for (var index = 0; index < Refused.Length; index++)
        {
            data.Add(index);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(RefusedScopes))]
    public async Task Two_scopes_no_scope_another_audience_or_another_casing_are_refused_by_both_methods_and_the_credential_is_not_asked(int index)
    {
        var scopes = Refused[index];
        var inner = new FakeCredential();
        var wrapper = Wrap(inner, VaultScope, "https://vault.azure.net//.default");
        var context = new TokenRequestContext(scopes);

        var sync = Assert.Throws<ReadOnlyGuardException>(() => wrapper.GetToken(context, TestContext.Current.CancellationToken));
        var async = await Assert.ThrowsAsync<ReadOnlyGuardException>(async () => await wrapper.GetTokenAsync(context, TestContext.Current.CancellationToken));

        Assert.Empty(inner.Requests);
        foreach (var exception in new[] { sync, async })
        {
            Assert.Contains("KeyVaultCertificates", exception.Message, StringComparison.Ordinal);
            Assert.Contains("not the one of its service", exception.Message, StringComparison.Ordinal);
            foreach (var scope in scopes.Where(scope => scope.Length > 3))
            {
                Assert.DoesNotContain(scope, exception.Message, StringComparison.Ordinal);
            }
        }
    }

    [Fact]
    public void A_default_request_context_is_refused()
    {
        var inner = new FakeCredential();

        Assert.Throws<ReadOnlyGuardException>(() => Wrap(inner, VaultScope).GetToken(default, TestContext.Current.CancellationToken));
        Assert.Empty(inner.Requests);
    }

    [Fact]
    public void A_wrapper_needs_a_credential_a_name_and_at_least_one_scope()
    {
        var inner = new FakeCredential();

        Assert.Throws<ArgumentNullException>(() => new AudienceCheckedCredential(null!, "x", [VaultScope]));
        Assert.Throws<ArgumentException>(() => new AudienceCheckedCredential(inner, string.Empty, [VaultScope]));
        Assert.Throws<ArgumentNullException>(() => new AudienceCheckedCredential(inner, "x", null!));
        Assert.Throws<ArgumentException>(() => new AudienceCheckedCredential(inner, "x", []));
    }

    // 2. The factory wraps the credential of both clients.

    [Fact]
    public void The_settings_keep_the_credential_of_the_caller()
    {
        using var harness = new AzureTestHarness();

        var factory = harness.CreateClients();

        Assert.Same(harness.Credential, factory.Settings.Credential);
    }

    public static TheoryData<AzureCloud, string> ArmScopes() => new()
    {
        { AzureCloud.Public, "https://management.azure.com//.default" },
        { AzureCloud.UsGovernment, "https://management.usgovcloudapi.net/.default" },
        { AzureCloud.China, "https://management.chinacloudapi.cn/.default" },
    };

    public static TheoryData<AzureCloud, string> VaultScopes() => new()
    {
        { AzureCloud.Public, "https://vault.azure.net/.default" },
        { AzureCloud.UsGovernment, "https://vault.usgovcloudapi.net/.default" },
        { AzureCloud.China, "https://vault.azure.cn/.default" },
    };

    [Theory]
    [MemberData(nameof(ArmScopes))]
    public async Task The_real_resource_manager_client_asks_for_exactly_the_default_scope_of_its_environment(AzureCloud cloud, string expectedScope)
    {
        using var harness = new AzureTestHarness();
        var host = AzureEndpoints.GetResourceManagerHost(cloud);
        harness.Handler.Override(request => request.Url.IdnHost == host, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{\"value\":[]}"));
        var factory = harness.CreateClients(options => options.Cloud = cloud);

        await foreach (var unused in factory.ArmClient.GetSubscriptions().GetAllAsync(TestContext.Current.CancellationToken))
        {
            Assert.Fail("The override returns an empty list.");
        }

        Assert.Equal(expectedScope, AzureEndpoints.GetArmEnvironment(cloud).DefaultScope);
        Assert.Equal([expectedScope], harness.Credential.Scopes);
        Assert.Single(harness.Handler.Requests);
    }

    [Theory]
    [MemberData(nameof(VaultScopes))]
    public async Task The_real_vault_client_asks_for_exactly_the_scope_of_the_vault_suffix_of_its_cloud(AzureCloud cloud, string expectedScope)
    {
        using var harness = new AzureTestHarness();
        var suffix = AzureEndpoints.GetVaultSuffix(cloud);
        var host = "kv-qday-scope." + suffix;
        harness.Handler.Override(
            request => request.Url.IdnHost == host,
            request => request.Authenticated
                ? FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{\"value\":[]}")
                : Challenge("resource=\"https://" + suffix + "\""));
        var factory = harness.CreateClients(options => options.Cloud = cloud);
        var reader = new KeyVaultCertificateReader(factory);

        var result = await reader.ReadAsync(
            new VaultToRead { VaultUri = new Uri("https://" + host + "/"), ScopeId = "https://" + host },
            Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance,
            TestContext.Current.CancellationToken);

        Assert.True(result.Completed);
        Assert.Equal([expectedScope], harness.Credential.Scopes);
    }

    // 3. A vault that asks for another audience.

    private static HttpResponseMessage Challenge(string parameters)
    {
        var response = FixtureReplayHandler.JsonResponse(HttpStatusCode.Unauthorized, "{\"error\":{\"code\":\"Unauthorized\",\"message\":\"AKV10000: Request is missing a Bearer or PoP token.\"}}");
        response.Headers.TryAddWithoutValidation("WWW-Authenticate", "Bearer authorization=\"https://login.microsoftonline.com/" + Tenant + "\", " + parameters);
        return response;
    }

    // The SDK caches a challenge for the whole process, so every case has a vault host of its own.
    public static TheoryData<string, string> HostileChallenges() => new()
    {
        { "kv-qday-evil-two", "scope=\"https://vault.azure.net/.default https://management.azure.com/.default\"" },
        { "kv-qday-evil-parent", "resource=\"https://azure.net\"" },
        { "kv-qday-evil-scope", "scope=\"https://azure.net/.default\"" },
    };

    [Theory]
    [MemberData(nameof(HostileChallenges))]
    public async Task A_vault_that_challenges_for_another_audience_ends_the_read_in_a_guard_exception_and_the_credential_is_never_asked(string vaultName, string challenge)
    {
        using var harness = new AzureTestHarness();
        var host = vaultName + ".vault.azure.net";
        harness.Handler.Override(request => request.Url.IdnHost == host && !request.Authenticated, _ => Challenge(challenge));
        harness.Handler.Override(request => request.Url.IdnHost == host && request.Authenticated, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{\"value\":[]}"));
        var reader = new KeyVaultCertificateReader(harness.CreateClients());

        var exception = await Assert.ThrowsAsync<ReadOnlyGuardException>(() => reader.ReadAsync(
            new VaultToRead { VaultUri = new Uri("https://" + host + "/"), ScopeId = "https://" + host },
            Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance,
            TestContext.Current.CancellationToken));

        Assert.Contains("KeyVaultCertificates", exception.Message, StringComparison.Ordinal);
        Assert.Empty(harness.Credential.Requests);
        Assert.DoesNotContain(harness.Handler.Requests, request => request.Authenticated);
    }

    [Fact]
    public async Task The_same_challenge_through_the_scanner_is_a_thrown_guard_exception_and_not_a_skipped_vault()
    {
        using var harness = new AzureTestHarness();
        const string Host = "kv-qday-evil-scanner.vault.azure.net";
        harness.Handler.Override(request => request.Url.IdnHost == Host && !request.Authenticated, _ => Challenge("resource=\"https://azure.net\""));
        var scanner = harness.CreateScanner();

        await Assert.ThrowsAsync<ReadOnlyGuardException>(() => scanner.GetVulnerableCertificatesAsync(new Uri("https://" + Host + "/"), cancellationToken: TestContext.Current.CancellationToken));

        Assert.Empty(harness.Credential.Requests);
    }

    [Fact]
    public async Task The_scope_of_the_arm_client_is_not_taken_from_a_response_and_the_two_recorded_scopes_are_all_a_full_walk_asks_for()
    {
        using var harness = new AzureTestHarness();
        var scanner = harness.CreateScanner();

        _ = await scanner.GetKeyVaultsAsync(CertificateFixtures.SubscriptionId, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken);
        _ = await scanner.GetVulnerableCertificatesAsync(CertificateFixtures.MainVaultUri, cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal([ArmScope, VaultScope], harness.Credential.Scopes);
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net;

using Azure.Core;

using QDay.Azure.Internal;
using QDay.Core.Model;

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

    public static TheoryData<string, string> ArmScopes() => new()
    {
        { TestEnvironments.Public, "https://management.azure.com//.default" },
        { TestEnvironments.UsGovernment, "https://management.usgovcloudapi.net/.default" },
        { TestEnvironments.China, "https://management.chinacloudapi.cn/.default" },
    };

    public static TheoryData<string, string> VaultScopes() => new()
    {
        { TestEnvironments.Public, "https://vault.azure.net/.default" },
        { TestEnvironments.UsGovernment, "https://vault.usgovcloudapi.net/.default" },
        { TestEnvironments.China, "https://vault.azure.cn/.default" },
    };

    [Theory]
    [MemberData(nameof(ArmScopes))]
    public async Task The_real_resource_manager_client_asks_for_exactly_the_default_scope_of_its_environment(string environment, string expectedScope)
    {
        using var harness = new AzureTestHarness();
        var host = TestEnvironments.Resolved(environment).ResourceManagerHost;
        harness.Handler.Override(request => request.Url.IdnHost == host, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{\"value\":[]}"));
        var factory = harness.CreateClients(options => options.ArmEnvironment = TestEnvironments.Arm(environment));

        await foreach (var unused in factory.ArmClient.GetSubscriptions().GetAllAsync(TestContext.Current.CancellationToken))
        {
            Assert.Fail("The override returns an empty list.");
        }

        Assert.Equal(expectedScope, TestEnvironments.Arm(environment).DefaultScope);
        Assert.Equal([expectedScope], harness.Credential.Scopes);
        Assert.Single(harness.Handler.Requests);
    }

    [Theory]
    [MemberData(nameof(VaultScopes))]
    public async Task The_real_vault_client_asks_for_exactly_the_scope_of_the_vault_suffix_of_its_environment(string environment, string expectedScope)
    {
        using var harness = new AzureTestHarness();
        var suffix = TestEnvironments.Resolved(environment).VaultSuffix;
        var host = "kv-qday-scope." + suffix;
        harness.Handler.Override(
            request => request.Url.IdnHost == host,
            request => request.Authenticated
                ? FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{\"value\":[]}")
                : Challenge("resource=\"https://" + suffix + "\""));
        var factory = harness.CreateClients(options => options.ArmEnvironment = TestEnvironments.Arm(environment));
        var reader = new KeyVaultCertificateReader(factory);

        var result = await reader.ReadAsync(
            new VaultToRead { VaultUri = new Uri("https://" + host + "/"), ScopeId = "https://" + host },
            Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance,
            TestContext.Current.CancellationToken);

        Assert.True(result.Completed);
        Assert.Equal([expectedScope], harness.Credential.Scopes);
    }

    // 3. A vault that asks for another audience.

    private static HttpResponseMessage Challenge(string parameters, string tenant = Tenant)
    {
        var response = FixtureReplayHandler.JsonResponse(HttpStatusCode.Unauthorized, "{\"error\":{\"code\":\"Unauthorized\",\"message\":\"AKV10000: Request is missing a Bearer or PoP token.\"}}");
        response.Headers.TryAddWithoutValidation("WWW-Authenticate", ChallengeHeader(parameters, tenant));
        return response;
    }

    private static string ChallengeHeader(string parameters, string tenant = Tenant) =>
        "Bearer authorization=\"https://login.microsoftonline.com/" + tenant + "\", " + parameters;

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

    // 4. Section 18.4: which scopes each client may ask for. A challenge for the Resource Manager scope never reaches the Key Vault wrapper, because the Key Vault
    // client refuses it first (18.5), so the allowlists need a direct test: nothing above shows that the Key Vault wrapper refuses the Resource Manager scope.

    public static TheoryData<string> Environments() => new()
    {
        TestEnvironments.Public,
        TestEnvironments.UsGovernment,
        TestEnvironments.China,
    };

    private static readonly IReadOnlyList<string> AllEnvironments = TestEnvironments.BuiltInNames;

    // The literal values: the Resource Manager scope of each built-in environment, and the two forms of its Key Vault scope.
    private static string ArmScopeOf(string environment) => environment switch
    {
        TestEnvironments.Public => "https://management.azure.com//.default",
        TestEnvironments.UsGovernment => "https://management.usgovcloudapi.net/.default",
        _ => "https://management.chinacloudapi.cn/.default",
    };

    private static string[] VaultScopesOf(string environment)
    {
        var suffix = environment switch
        {
            TestEnvironments.Public => "vault.azure.net",
            TestEnvironments.UsGovernment => "vault.usgovcloudapi.net",
            _ => "vault.azure.cn",
        };
        return ["https://" + suffix + "/.default", "https://" + suffix + "//.default"];
    }

    // Asks the wrapper by both methods and returns what happened to each request: the token, or the exception.
    private static async Task<(string Scope, bool Accepted)[]> AskAsync(AudienceCheckedCredential wrapper, IEnumerable<string> scopes)
    {
        var results = new List<(string, bool)>();
        foreach (var scope in scopes)
        {
            var context = new TokenRequestContext([scope]);
            var sync = Record.Exception(() => wrapper.GetToken(context, TestContext.Current.CancellationToken));
            var async = await Record.ExceptionAsync(async () => await wrapper.GetTokenAsync(context, TestContext.Current.CancellationToken));

            // Both methods must say the same.
            Assert.Equal(sync is null, async is null);
            Assert.True(sync is null || sync is ReadOnlyGuardException, scope);
            Assert.True(async is null || async is ReadOnlyGuardException, scope);
            results.Add((scope, sync is null));
        }

        return [.. results];
    }

    [Theory]
    [MemberData(nameof(Environments))]
    public async Task The_key_vault_wrapper_accepts_the_two_vault_scopes_of_its_environment_and_nothing_else_and_the_inner_credential_is_asked_only_when_it_accepts(string environment)
    {
        var inner = new FakeCredential();
        var wrapper = AzureClientFactory.CreateKeyVaultCredential(inner, TestEnvironments.Resolved(environment));
        var accepted = VaultScopesOf(environment);
        var refused = new List<string> { ArmScopeOf(environment) };
        foreach (var other in AllEnvironments.Where(other => other != environment))
        {
            refused.Add(ArmScopeOf(other));
            refused.AddRange(VaultScopesOf(other));
        }

        var results = await AskAsync(wrapper, accepted.Concat(refused));

        Assert.Equal(accepted, results.Where(result => result.Accepted).Select(result => result.Scope));
        Assert.Equal(refused, results.Where(result => !result.Accepted).Select(result => result.Scope));

        // Each accepted scope was asked once by each method, and nothing else reached the credential.
        Assert.Equal(accepted.Length * 2, inner.Requests.Count);
        Assert.Equal(accepted.Order(StringComparer.Ordinal), inner.Scopes);
    }

    [Theory]
    [MemberData(nameof(Environments))]
    public async Task The_resource_manager_wrapper_accepts_the_scope_of_its_environment_and_nothing_else_and_the_inner_credential_is_asked_only_when_it_accepts(string environment)
    {
        var inner = new FakeCredential();
        var wrapper = AzureClientFactory.CreateResourceManagerCredential(inner, TestEnvironments.Resolved(environment));
        var accepted = new[] { ArmScopeOf(environment) };
        var refused = new List<string>(VaultScopesOf(environment));
        foreach (var other in AllEnvironments.Where(other => other != environment))
        {
            refused.Add(ArmScopeOf(other));
            refused.AddRange(VaultScopesOf(other));
        }

        var results = await AskAsync(wrapper, accepted.Concat(refused));

        Assert.Equal(accepted, results.Where(result => result.Accepted).Select(result => result.Scope));
        Assert.Equal(refused, results.Where(result => !result.Accepted).Select(result => result.Scope));
        Assert.Equal(2, inner.Requests.Count);
        Assert.Equal(accepted, inner.Scopes);
    }

    [Theory]
    [MemberData(nameof(Environments))]
    public void The_wrappers_name_their_client_in_the_message_of_a_refusal(string environment)
    {
        var inner = new FakeCredential();
        var vaultRequest = new TokenRequestContext([ArmScopeOf(environment)]);
        var armRequest = new TokenRequestContext([VaultScopesOf(environment)[0]]);

        var vault = Assert.Throws<ReadOnlyGuardException>(() => AzureClientFactory.CreateKeyVaultCredential(inner, TestEnvironments.Resolved(environment)).GetToken(vaultRequest, TestContext.Current.CancellationToken));
        var arm = Assert.Throws<ReadOnlyGuardException>(() => AzureClientFactory.CreateResourceManagerCredential(inner, TestEnvironments.Resolved(environment)).GetToken(armRequest, TestContext.Current.CancellationToken));

        Assert.Contains("KeyVaultCertificates", vault.Message, StringComparison.Ordinal);
        Assert.Contains("ResourceManager", arm.Message, StringComparison.Ordinal);
        Assert.Empty(inner.Requests);
    }

    // 5. Section 18.5: a challenge that the Key Vault client refuses by itself. The client checks, before it asks the credential, that the resource of the challenge
    // belongs to the vault host. That refusal is an InvalidOperationException of the SDK and not QDay's: the vault is a skipped entry and the scan goes on. A challenge
    // that passes the client's own check and asks for another scope is QDay's refusal (the tests of section 3 above) and stops the scan. The credential is asked in neither case.

    private const string OtherTenant = "44444444-4444-4444-4444-444444444444";

    // vault host name, the kind of challenge. Every row has a vault host of its own, because the SDK remembers a challenge for the whole process.
    public static TheoryData<string, string> ChallengesTheClientRefusesItself() => new()
    {
        { "kv-qday-arm-resource", "resource" },
        { "kv-qday-arm-scope", "scope" },
        { "kv-qday-arm-userinfo", "userinfo" },
        { "kv-qday-arm-two-headers", "two-headers" },
    };

    private static HttpResponseMessage RefusedChallenge(string kind)
    {
        switch (kind)
        {
            case "resource":
                return Challenge("resource=\"https://management.azure.com\"");
            case "scope":
                return Challenge("scope=\"https://management.azure.com/.default\"");
            case "userinfo":
                return Challenge("resource=\"https://management.azure.com@vault.azure.net\"");
            default:
                // Two WWW-Authenticate headers: the first names the Resource Manager, the second the vault.
                var response = Challenge("resource=\"https://management.azure.com\"");
                response.Headers.TryAddWithoutValidation("WWW-Authenticate", ChallengeHeader("resource=\"https://vault.azure.net\""));
                return response;
        }
    }

    [Theory]
    [MemberData(nameof(ChallengesTheClientRefusesItself))]
    public async Task A_challenge_for_the_resource_manager_that_the_key_vault_client_refuses_by_itself_is_a_skipped_vault_and_the_credential_is_never_asked(string vaultName, string kind)
    {
        using var harness = new AzureTestHarness();
        var host = vaultName + ".vault.azure.net";
        harness.Handler.Override(request => request.Url.IdnHost == host && !request.Authenticated, _ => RefusedChallenge(kind));
        harness.Handler.Override(request => request.Url.IdnHost == host && request.Authenticated, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{\"value\":[]}"));
        var scanner = harness.CreateScanner();

        var scan = await scanner.GetVulnerableCertificatesAsync(new Uri("https://" + host + "/"), cancellationToken: TestContext.Current.CancellationToken);

        Assert.False(scan.IsComplete);
        Assert.Equal(0, scan.CertificatesExamined);
        var skipped = Assert.Single(scan.Skipped);
        Assert.Equal((SkipReason.Error, "UnreadableResponse", "Microsoft.KeyVault/vaults"), (skipped.Reason, skipped.ErrorCode, skipped.ResourceType));
        Assert.Empty(harness.Credential.Requests);
        Assert.DoesNotContain(harness.Handler.Requests, request => request.Authenticated);
    }

    [Fact]
    public async Task A_challenge_that_names_another_tenant_gives_the_credential_that_tenant_with_the_vault_scope_and_nothing_else()
    {
        using var harness = new AzureTestHarness();
        const string Host = "kv-qday-other-tenant.vault.azure.net";
        harness.Handler.Override(request => request.Url.IdnHost == Host && !request.Authenticated, _ => Challenge("resource=\"https://vault.azure.net\"", OtherTenant));
        harness.Handler.Override(request => request.Url.IdnHost == Host && request.Authenticated, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{\"value\":[]}"));
        var reader = new KeyVaultCertificateReader(harness.CreateClients());

        var result = await reader.ReadAsync(
            new VaultToRead { VaultUri = new Uri("https://" + Host + "/"), ScopeId = "https://" + Host },
            Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance,
            TestContext.Current.CancellationToken);

        // The tenant comes from the service's challenge and is handed to the credential unchanged; the scope is still the one of the vault.
        Assert.True(result.Completed);
        Assert.NotEmpty(harness.Credential.Requests);
        Assert.All(harness.Credential.Requests, request =>
        {
            Assert.Equal([VaultScope], request.Scopes);
            Assert.Equal(OtherTenant, request.TenantId);
        });
    }
}

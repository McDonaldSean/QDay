// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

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
}

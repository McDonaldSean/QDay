// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Core;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>
/// The read-only guard and the audience check of the credential under an environment of the caller's own (<c>management.contoso.example</c>, vaults under
/// <c>vault.contoso.example</c>), and the reverse: under the public cloud nothing of the custom environment gets through. The rules that the guard enforces are
/// the ones of <see cref="ReadOnlyGuardTests"/> and <see cref="ReadOnlyGuardHardeningTests"/>; these tests show that the allowed host and the allowed scopes come from the environment.
/// </summary>
public class CustomEnvironmentGuardTests
{
    private const string ArmVersion = "api-version=2022-12-01";
    private const string VaultVersion = "api-version=2026-04-01";
    private const string CustomVaultHost = "kv-qday-main.vault.contoso.example";

    private static readonly ResolvedEnvironment Custom = TestEnvironments.CustomResolved;

    private static void AssertAllowed(ReadOnlyGuard guard, string method, string url)
    {
        guard.Check(method, new Uri(url), []);
        guard.Check(TestRequests.Create(method, url));
    }

    private static void AssertRefused(ReadOnlyGuard guard, string method, string url)
    {
        Assert.Throws<ReadOnlyGuardException>(() => guard.Check(method, new Uri(url), []));
        Assert.Throws<ReadOnlyGuardException>(() => guard.Check(TestRequests.Create(method, url)));
    }

    // The guard of the Resource Manager client.

    [Theory]
    [InlineData("GET", "https://management.contoso.example/subscriptions?" + ArmVersion)]
    [InlineData("GET", "https://management.contoso.example/tenants?" + ArmVersion)]
    [InlineData("GET", "https://management.contoso.example/subscriptions/11111111-1111-1111-1111-111111111111?" + ArmVersion)]
    [InlineData("POST", "https://management.contoso.example/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01")]
    [InlineData("GET", "https://MANAGEMENT.contoso.example:443/tenants?" + ArmVersion)]
    public void The_resource_manager_guard_allows_the_custom_host(string method, string url)
    {
        AssertAllowed(ReadOnlyGuard.ForResourceManager(Custom), method, url);
    }

    [Theory]
    [InlineData("GET", "https://management.azure.com/subscriptions?" + ArmVersion)]
    [InlineData("GET", "https://management.usgovcloudapi.net/subscriptions?" + ArmVersion)]
    [InlineData("GET", "https://management.chinacloudapi.cn/subscriptions?" + ArmVersion)]
    [InlineData("POST", "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01")]
    [InlineData("GET", "https://" + CustomVaultHost + "/certificates?" + VaultVersion)]
    [InlineData("GET", "https://kv-qday-main.vault.azure.net/certificates?" + VaultVersion)]
    [InlineData("GET", "https://vault.contoso.example/subscriptions?" + ArmVersion)]
    [InlineData("GET", "https://management.contoso.example.evil.example/subscriptions?" + ArmVersion)]
    [InlineData("GET", "https://evil.management.contoso.example/subscriptions?" + ArmVersion)]
    [InlineData("GET", "http://management.contoso.example/subscriptions?" + ArmVersion)]
    [InlineData("GET", "https://management.contoso.example:8443/subscriptions?" + ArmVersion)]
    public void The_resource_manager_guard_of_the_custom_environment_refuses_every_other_host(string method, string url)
    {
        AssertRefused(ReadOnlyGuard.ForResourceManager(Custom), method, url);
    }

    [Theory]
    [InlineData("GET", "https://management.contoso.example/subscriptions?" + ArmVersion)]
    [InlineData("GET", "https://management.contoso.example/tenants?" + ArmVersion)]
    public void The_resource_manager_guard_of_the_public_cloud_refuses_the_custom_host(string method, string url)
    {
        AssertRefused(ReadOnlyGuard.ForResourceManager(ResolvedEnvironment.Public), method, url);
    }

    // The guard of a vault client.

    [Theory]
    [InlineData("GET", "https://" + CustomVaultHost + "/certificates?" + VaultVersion + "&includePending=false")]
    [InlineData("GET", "https://" + CustomVaultHost + "/certificates/x/versions?" + VaultVersion + "&maxresults=25")]
    [InlineData("GET", "https://" + CustomVaultHost + "/certificates/x/0123456789abcdef0123456789abcdef?" + VaultVersion)]
    [InlineData("GET", "https://KV-QDAY-MAIN.vault.contoso.example:443/certificates?" + VaultVersion)]
    public void The_vault_guard_allows_exactly_its_own_custom_host(string method, string url)
    {
        AssertAllowed(ReadOnlyGuard.ForCertificateVault(Custom, CustomVaultHost), method, url);
    }

    [Theory]
    [InlineData("https://kv-qday-other.vault.contoso.example/certificates?" + VaultVersion)]
    [InlineData("https://kv-qday-main.vault.azure.net/certificates?" + VaultVersion)]
    [InlineData("https://kv-qday-main.vault.usgovcloudapi.net/certificates?" + VaultVersion)]
    [InlineData("https://management.contoso.example/certificates?" + VaultVersion)]
    [InlineData("https://management.azure.com/certificates?" + VaultVersion)]
    [InlineData("https://vault.contoso.example/certificates?" + VaultVersion)]
    [InlineData("https://kv-qday-main.vault.contoso.example.evil.example/certificates?" + VaultVersion)]
    [InlineData("https://a.kv-qday-main.vault.contoso.example/certificates?" + VaultVersion)]
    [InlineData("https://kv-qday-main.vault.contoso.example./certificates?" + VaultVersion)]
    [InlineData("https://kv-qday-main.vault.contoso.example:8443/certificates?" + VaultVersion)]
    [InlineData("http://kv-qday-main.vault.contoso.example/certificates?" + VaultVersion)]
    public void The_vault_guard_of_the_custom_environment_refuses_another_vault_of_the_suffix_and_every_other_host(string url)
    {
        AssertRefused(ReadOnlyGuard.ForCertificateVault(Custom, CustomVaultHost), "GET", url);
    }

    [Theory]
    [InlineData("kv-qday-main.vault.azure.net")]
    [InlineData("kv-qday-main.vault.usgovcloudapi.net")]
    [InlineData("management.contoso.example")]
    [InlineData("vault.contoso.example")]
    [InlineData("a.b.vault.contoso.example")]
    [InlineData("KV-QDAY-MAIN.vault.contoso.example")]
    [InlineData("kv-qday-main.vault.contoso.example.")]
    [InlineData("")]
    public void A_vault_guard_cannot_be_made_for_a_host_outside_the_suffix_of_the_custom_environment(string host)
    {
        Assert.Throws<ArgumentException>(() => ReadOnlyGuard.ForCertificateVault(Custom, host));
    }

    [Fact]
    public void Under_the_public_cloud_a_host_under_the_custom_suffix_is_refused()
    {
        Assert.Throws<ArgumentException>(() => ReadOnlyGuard.ForCertificateVault(ResolvedEnvironment.Public, CustomVaultHost));
        Assert.Throws<ArgumentException>(() => ReadOnlyGuard.ForCertificateVault(ResolvedEnvironment.UsGovernment, CustomVaultHost));

        // A guard of a public vault refuses the custom host too, whatever its route.
        var publicVault = ReadOnlyGuard.ForCertificateVault(ResolvedEnvironment.Public, "kv-qday-main.vault.azure.net");
        AssertRefused(publicVault, "GET", "https://" + CustomVaultHost + "/certificates?" + VaultVersion);
        AssertRefused(ReadOnlyGuard.ForResourceManager(ResolvedEnvironment.Public), "GET", "https://" + CustomVaultHost + "/subscriptions?" + ArmVersion);
    }

    [Fact]
    public void A_guard_that_refuses_everything_refuses_the_custom_hosts_too()
    {
        var denyAll = ReadOnlyGuard.DenyAll(Custom);

        AssertRefused(denyAll, "GET", "https://management.contoso.example/subscriptions?" + ArmVersion);
        AssertRefused(denyAll, "GET", "https://" + CustomVaultHost + "/certificates?" + VaultVersion);
    }

    [Fact]
    public void The_custom_guards_keep_the_rules_about_methods_and_routes()
    {
        var resourceManager = ReadOnlyGuard.ForResourceManager(Custom);
        var vault = ReadOnlyGuard.ForCertificateVault(Custom, CustomVaultHost);

        AssertRefused(resourceManager, "DELETE", "https://management.contoso.example/subscriptions/11111111-1111-1111-1111-111111111111?" + ArmVersion);
        AssertRefused(resourceManager, "PUT", "https://management.contoso.example/subscriptions?" + ArmVersion);
        AssertRefused(resourceManager, "GET", "https://management.contoso.example/subscriptions");
        AssertRefused(vault, "POST", "https://" + CustomVaultHost + "/certificates/x/create?" + VaultVersion);
        AssertRefused(vault, "GET", "https://" + CustomVaultHost + "/secrets/x?" + VaultVersion);
        AssertRefused(vault, "GET", "https://" + CustomVaultHost + "/keys?" + VaultVersion);
    }

    // The scopes of the credential.

    private const string CustomArmScope = "https://management.contoso.example/.default";
    private const string CustomVaultScope = "https://vault.contoso.example/.default";
    private const string CustomVaultScopeSlash = "https://vault.contoso.example//.default";
    private const string PublicArmScope = "https://management.azure.com//.default";
    private const string PublicVaultScope = "https://vault.azure.net/.default";
    private const string PublicVaultScopeSlash = "https://vault.azure.net//.default";

    private static async Task<bool[]> AskedAsync(AudienceCheckedCredential wrapper, FakeCredential inner, params string[] scopes)
    {
        var accepted = new List<bool>();
        foreach (var scope in scopes)
        {
            var context = new TokenRequestContext([scope]);
            var before = inner.Requests.Count;
            var sync = Record.Exception(() => wrapper.GetToken(context, TestContext.Current.CancellationToken));
            var async = await Record.ExceptionAsync(async () => await wrapper.GetTokenAsync(context, TestContext.Current.CancellationToken));

            Assert.Equal(sync is null, async is null);
            Assert.True(sync is null || sync is ReadOnlyGuardException, scope);
            Assert.Equal(sync is null ? before + 2 : before, inner.Requests.Count);
            accepted.Add(sync is null);
        }

        return [.. accepted];
    }

    [Fact]
    public async Task The_resource_manager_client_of_the_custom_environment_may_ask_only_for_the_default_scope_of_that_environment()
    {
        var inner = new FakeCredential();
        var wrapper = AzureClientFactory.CreateResourceManagerCredential(inner, Custom);

        var accepted = await AskedAsync(wrapper, inner, CustomArmScope, PublicArmScope, CustomVaultScope, CustomVaultScopeSlash, PublicVaultScope, PublicVaultScopeSlash, "https://management.contoso.example//.default", "https://management.usgovcloudapi.net/.default");

        Assert.Equal([true, false, false, false, false, false, false, false], accepted);
        Assert.Equal(CustomArmScope, TestEnvironments.Custom.DefaultScope);
    }

    [Fact]
    public async Task The_key_vault_client_of_the_custom_environment_may_ask_only_for_the_two_scopes_of_the_custom_suffix()
    {
        var inner = new FakeCredential();
        var wrapper = AzureClientFactory.CreateKeyVaultCredential(inner, Custom);

        var accepted = await AskedAsync(wrapper, inner, CustomVaultScope, CustomVaultScopeSlash, PublicVaultScope, PublicVaultScopeSlash, PublicArmScope, CustomArmScope, "https://management.contoso.example/.default", "https://contoso.example/.default");

        Assert.Equal([true, true, false, false, false, false, false, false], accepted);
    }

    [Fact]
    public async Task Under_the_public_cloud_the_scopes_of_the_custom_environment_are_refused()
    {
        var armInner = new FakeCredential();
        var vaultInner = new FakeCredential();

        var arm = await AskedAsync(AzureClientFactory.CreateResourceManagerCredential(armInner, ResolvedEnvironment.Public), armInner, PublicArmScope, CustomArmScope, CustomVaultScope);
        var vault = await AskedAsync(AzureClientFactory.CreateKeyVaultCredential(vaultInner, ResolvedEnvironment.Public), vaultInner, PublicVaultScope, PublicVaultScopeSlash, CustomVaultScope, CustomVaultScopeSlash, CustomArmScope);

        Assert.Equal([true, false, false], arm);
        Assert.Equal([true, true, false, false, false], vault);
    }

    [Fact]
    public void The_credential_wrappers_refuse_a_missing_environment()
    {
        var inner = new FakeCredential();

        Assert.Throws<ArgumentNullException>(() => AzureClientFactory.CreateResourceManagerCredential(inner, null!));
        Assert.Throws<ArgumentNullException>(() => AzureClientFactory.CreateKeyVaultCredential(inner, null!));
    }
}

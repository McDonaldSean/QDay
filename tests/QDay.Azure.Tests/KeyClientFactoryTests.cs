// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Core;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>The key client of the factory: the same walls as the certificate client, and the SDK's own request forms that the guard has to know.</summary>
public class KeyClientFactoryTests
{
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
        var inner = new FakeCredential();
        var environment = ResolvedEnvironment.Public;
        var credential = new AzureClientFactory(AzureSettings.Create(new AzureScanOptions { Credential = inner })).CredentialOf(kind);
        IReadOnlyList<string> own = kind == AzureClientKind.ResourceManager ? [environment.ResourceManagerScope] : environment.KeyVaultScopes;
        IReadOnlyList<string> foreign = kind == AzureClientKind.ResourceManager ? environment.KeyVaultScopes : [environment.ResourceManagerScope];

        foreach (var scope in foreign)
        {
            var refusal = Assert.Throws<ReadOnlyGuardException>(() => credential.GetToken(new TokenRequestContext([scope]), TestContext.Current.CancellationToken));
            Assert.Contains(kind + " client", refusal.Message, StringComparison.Ordinal);
        }

        Assert.Empty(inner.Requests);

        foreach (var scope in own)
        {
            credential.GetToken(new TokenRequestContext([scope]), TestContext.Current.CancellationToken);
        }

        Assert.NotEmpty(inner.Requests);
        Assert.All(inner.Requests, request => Assert.Contains(Assert.Single(request.Scopes), own));
    }

    [Fact]
    public void There_is_no_credential_for_a_kind_of_client_that_does_not_exist()
    {
        var factory = new AzureClientFactory(AzureSettings.Create(new AzureScanOptions { Credential = new FakeCredential() }));

        Assert.Throws<ArgumentOutOfRangeException>(() => factory.CredentialOf((AzureClientKind)99));
    }
}

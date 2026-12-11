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
}

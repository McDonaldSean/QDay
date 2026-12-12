// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

public class KeyVaultCertificateReferenceTests
{
    private const string Version = "0123456789abcdef0123456789abcdef";

    [Fact]
    public void A_secret_id_without_a_version_names_the_current_version_of_the_certificate()
    {
        Assert.True(KeyVaultCertificateReference.TryParse("https://KV-Example.vault.azure.net/secrets/web-cert", ResolvedEnvironment.Public, out var reference));

        Assert.Equal(new KeyVaultCertificateReference("kv-example.vault.azure.net", "web-cert", null), reference);
        Assert.Equal("https://kv-example.vault.azure.net/certificates/web-cert", reference.CertificateUri);
    }

    [Fact]
    public void A_secret_id_with_a_version_names_that_version()
    {
        Assert.True(KeyVaultCertificateReference.TryParse("https://kv-example.vault.azure.net/secrets/web-cert/" + Version.ToUpperInvariant(), ResolvedEnvironment.Public, out var reference));

        Assert.Equal(Version.ToUpperInvariant(), reference.Version);
        Assert.Equal("https://kv-example.vault.azure.net/certificates/web-cert/" + Version.ToUpperInvariant(), reference.CertificateUri);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("http://kv-example.vault.azure.net/secrets/web-cert")]
    [InlineData("ftp://kv-example.vault.azure.net/secrets/web-cert")]
    [InlineData("kv-example.vault.azure.net/secrets/web-cert")]
    [InlineData("https://kv-example.vault.azure.net:443/secrets/web-cert")]
    [InlineData("https://kv-example.vault.azure.net:8443/secrets/web-cert")]
    [InlineData("https://user@kv-example.vault.azure.net/secrets/web-cert")]
    [InlineData("https://kv-example.vault.azure.net/secrets/web-cert?x=1")]
    [InlineData("https://kv-example.vault.azure.net/secrets/web-cert#fragment")]
    [InlineData("https://kv-example.vault.azure.net/secrets/web%2Dcert")]
    [InlineData("https://kv-example.vault.azure.net\\secrets\\web-cert")]
    [InlineData("https://other.example.test/secrets/web-cert")]
    [InlineData("https://kv-example.vault.azure.net.evil.example/secrets/web-cert")]
    [InlineData("https://kv-example.vault.usgovcloudapi.net/secrets/web-cert")]
    [InlineData("https://kv-example.vault.azure.net/certificates/web-cert")]
    [InlineData("https://kv-example.vault.azure.net/keys/web-cert")]
    [InlineData("https://kv-example.vault.azure.net/secrets")]
    [InlineData("https://kv-example.vault.azure.net/secrets/")]
    [InlineData("https://kv-example.vault.azure.net/secrets/web-cert/")]
    [InlineData("https://kv-example.vault.azure.net/secrets/web_cert")]
    [InlineData("https://kv-example.vault.azure.net/secrets/web.cert")]
    [InlineData("https://kv-example.vault.azure.net/secrets/issuers")]
    [InlineData("https://kv-example.vault.azure.net/secrets/Contacts")]
    [InlineData("https://kv-example.vault.azure.net/secrets/web-cert/0123")]
    [InlineData("https://kv-example.vault.azure.net/secrets/web-cert/0123456789abcdef0123456789abcdeg")]
    [InlineData("https://kv-example.vault.azure.net/secrets/web-cert/0123456789abcdef0123456789abcdef/more")]
    [InlineData("https://kv-example.vault.azure.net//secrets/web-cert")]
    [InlineData("https://kv-example.vault.azure.net/SECRETS/web-cert")]
    [InlineData("https://kv-ex\u00e4mple.vault.azure.net/secrets/web-cert")]
    public void A_secret_id_that_is_not_strictly_the_secret_of_a_certificate_of_a_vault_of_the_environment_is_not_read(string? text)
    {
        Assert.False(KeyVaultCertificateReference.TryParse(text, ResolvedEnvironment.Public, out _));
    }

    [Fact]
    public void A_name_of_more_than_127_characters_is_not_read()
    {
        Assert.False(KeyVaultCertificateReference.TryParse("https://kv-example.vault.azure.net/secrets/" + new string('a', 128), ResolvedEnvironment.Public, out _));
        Assert.True(KeyVaultCertificateReference.TryParse("https://kv-example.vault.azure.net/secrets/" + new string('a', 127), ResolvedEnvironment.Public, out _));
    }
}

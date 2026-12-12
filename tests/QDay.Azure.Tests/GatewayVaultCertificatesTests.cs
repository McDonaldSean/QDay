// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using QDay.Azure.Internal;
using QDay.Core.Model;

namespace QDay.Azure.Tests;

public class GatewayVaultCertificatesTests
{
    private const string Version = "0123456789abcdef0123456789abcdef";
    private static readonly byte[] Cer = PublicCertBundles.Rsa();

    private static readonly KeyVaultCertificateReference Current = new("kv-example.vault.azure.net", "web-cert", null);
    private static readonly KeyVaultCertificateReference Versioned = new("kv-example.vault.azure.net", "web-cert", Version);

    private static GatewayVaultCertificates Source(FakeVaultCertificateClient client, List<Uri>? vaults = null) =>
        new(vaultUri =>
        {
            vaults?.Add(vaultUri);
            return client;
        });

    [Fact]
    public async Task A_reference_without_a_version_asks_for_the_current_version_of_the_certificate_of_that_vault()
    {
        var client = new FakeVaultCertificateClient(new() { ["web-cert"] = Cer });
        List<Uri> vaults = [];

        var read = await Source(client, vaults).GetAsync(Current, TestContext.Current.CancellationToken);

        Assert.Equal(Cer, read.Cer);
        Assert.Equal(["web-cert"], client.Requested);
        Assert.Equal([new Uri("https://kv-example.vault.azure.net/")], vaults);
    }

    [Fact]
    public async Task A_reference_with_a_version_asks_for_that_version()
    {
        var client = new FakeVaultCertificateClient(new() { ["web-cert/" + Version] = Cer });

        var read = await Source(client).GetAsync(Versioned, TestContext.Current.CancellationToken);

        Assert.Equal(Cer, read.Cer);
        Assert.Equal(["web-cert/" + Version], client.Requested);
    }

    [Fact]
    public async Task A_certificate_is_read_once_per_run_and_a_version_is_another_certificate()
    {
        var client = new FakeVaultCertificateClient(new() { ["web-cert"] = Cer, ["web-cert/" + Version] = Cer });
        var source = Source(client);

        await source.GetAsync(Current, TestContext.Current.CancellationToken);
        await source.GetAsync(Current, TestContext.Current.CancellationToken);
        await source.GetAsync(Versioned, TestContext.Current.CancellationToken);
        await source.GetAsync(Versioned, TestContext.Current.CancellationToken);

        Assert.Equal(["web-cert", "web-cert/" + Version], client.Requested);
    }

    [Fact]
    public async Task Reads_that_start_at_the_same_time_cause_one_request()
    {
        var client = new FakeVaultCertificateClient(new() { ["web-cert"] = Cer });
        var source = Source(client);

        await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => source.GetAsync(Current, TestContext.Current.CancellationToken)));

        Assert.Equal(["web-cert"], client.Requested);
    }

    [Fact]
    public async Task A_certificate_that_is_not_found_is_a_secret_that_is_not_a_certificate_and_the_answer_is_kept()
    {
        var client = new FakeVaultCertificateClient(failures: new() { ["web-cert"] = KeyVaultTestData.Failure(404, "CertificateNotFound") });
        var source = Source(client);

        var first = await source.GetAsync(Current, TestContext.Current.CancellationToken);
        var second = await source.GetAsync(Current, TestContext.Current.CancellationToken);

        Assert.Equal((null, SkipReason.NotFound, "KeyVaultCertificateNotFound"), (first.Cer, first.Reason, first.Code));
        Assert.Same(first, second);
        Assert.Single(client.Requested);
    }

    [Fact]
    public async Task A_vault_that_throttles_is_not_asked_again_for_another_certificate()
    {
        var client = new FakeVaultCertificateClient(
            certificates: new() { ["other-cert"] = Cer },
            failures: new() { ["web-cert"] = KeyVaultTestData.Failure(429, "TooManyRequests") });
        var source = Source(client);

        var first = await source.GetAsync(Current, TestContext.Current.CancellationToken);
        var second = await source.GetAsync(new KeyVaultCertificateReference("KV-EXAMPLE.vault.azure.net", "other-cert", null), TestContext.Current.CancellationToken);
        var otherVault = await source.GetAsync(new KeyVaultCertificateReference("kv-other.vault.azure.net", "other-cert", null), TestContext.Current.CancellationToken);

        Assert.Equal(SkipReason.Throttled, first.Reason);
        Assert.Same(first, second);
        Assert.Equal(Cer, otherVault.Cer);
        Assert.Equal(["web-cert", "other-cert"], client.Requested);
    }

    [Fact]
    public async Task A_certificate_that_is_forbidden_does_not_stop_the_other_certificates_of_its_vault()
    {
        var client = new FakeVaultCertificateClient(
            certificates: new() { ["other-cert"] = Cer },
            failures: new() { ["web-cert"] = KeyVaultTestData.Failure(403, "ForbiddenByRbac") });
        var source = Source(client);

        await source.GetAsync(Current, TestContext.Current.CancellationToken);
        var second = await source.GetAsync(new KeyVaultCertificateReference("kv-example.vault.azure.net", "other-cert", null), TestContext.Current.CancellationToken);

        Assert.Equal(Cer, second.Cer);
        Assert.Equal(["web-cert", "other-cert"], client.Requested);
    }

    [Theory]
    [InlineData(403, "ForbiddenByRbac", SkipReason.Forbidden)]
    [InlineData(429, "TooManyRequests", SkipReason.Throttled)]
    public async Task A_failure_that_the_error_mapping_knows_is_the_reason_and_the_code_of_the_read(int status, string code, SkipReason reason)
    {
        var client = new FakeVaultCertificateClient(failures: new() { ["web-cert"] = KeyVaultTestData.Failure(status, code) });

        var read = await Source(client).GetAsync(Current, TestContext.Current.CancellationToken);

        Assert.Null(read.Cer);
        Assert.Equal(reason, read.Reason);
        Assert.Equal(code, read.Code);
    }

    [Fact]
    public async Task A_certificate_without_content_is_not_a_certificate()
    {
        var client = new FakeVaultCertificateClient(new() { ["web-cert"] = [] });

        var read = await Source(client).GetAsync(Current, TestContext.Current.CancellationToken);

        Assert.Equal((null, SkipReason.Unsupported, "NoCertificateContent"), (read.Cer, read.Reason, read.Code));
    }

    [Fact]
    public async Task A_refusal_of_the_guard_is_thrown_and_not_kept()
    {
        var client = new FakeVaultCertificateClient(failures: new() { ["web-cert"] = new ReadOnlyGuardException("refused") });
        var source = Source(client);

        await Assert.ThrowsAsync<ReadOnlyGuardException>(() => source.GetAsync(Current, TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<ReadOnlyGuardException>(() => source.GetAsync(Current, TestContext.Current.CancellationToken));

        Assert.Equal(2, client.Requested.Count);
    }

    [Fact]
    public async Task A_caller_that_cancelled_gets_the_cancellation_and_no_request_is_kept()
    {
        var client = new FakeVaultCertificateClient(new() { ["web-cert"] = Cer });
        var source = Source(client);
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => source.GetAsync(Current, cancelled.Token));
        var read = await source.GetAsync(Current, TestContext.Current.CancellationToken);

        Assert.Equal(Cer, read.Cer);
    }
}

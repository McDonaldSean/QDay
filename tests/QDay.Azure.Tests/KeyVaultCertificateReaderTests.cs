// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Azure.Security.KeyVault.Certificates;

using Microsoft.Extensions.Logging.Abstractions;

using QDay.Azure.Internal;
using QDay.Core.Algorithms;
using QDay.Core.Model;

using static QDay.Azure.Tests.KeyVaultTestData;

namespace QDay.Azure.Tests;

public class KeyVaultCertificateReaderTests
{
    private const string CertificateType = "Microsoft.KeyVault/vaults/certificates";
    private const string VaultType = "Microsoft.KeyVault/vaults";

    private static readonly DateTimeOffset NotBefore = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly byte[] RsaCertificate = Make(RSA.Create(2048));
    private static readonly byte[] EcCertificate = Make(ECDsa.Create(ECCurve.NamedCurves.nistP256));

    [Fact]
    public async Task Certificates_listed_over_two_pages_are_all_read_with_their_location_and_key()
    {
        var client = new FakeCertificateClient(
            [CertificatePage("next", "first", "second"), CertificatePage(null, "third")],
            new() { ["first"] = Certificate("first", RsaCertificate), ["second"] = Certificate("second", RsaCertificate), ["third"] = Certificate("third", RsaCertificate) });

        var result = await ReadAsync(client);

        Assert.True(result.Completed);
        Assert.Empty(result.Skipped);
        Assert.False(client.IncludePending);
        Assert.Equal(["first", "second", "third"], result.Assets.Select(asset => asset.Name));

        var asset = result.Assets[0];
        Assert.Equal("https://" + Host + "/certificates/first", asset.Id);
        Assert.Equal("https://" + Host + "/certificates/first", asset.Location.ResourceId);
        Assert.Equal(ArmId, asset.Location.ParentResourceId);
        Assert.Equal(CertificateType, asset.Location.ResourceType);
        Assert.Equal("RSA-2048", asset.Algorithms[0].Algorithm.Name);
        Assert.Equal(QuantumSafety.Vulnerable, asset.Algorithms[0].Algorithm.Safety);
    }

    [Fact]
    public async Task An_elliptic_curve_certificate_gives_its_curve()
    {
        var client = new FakeCertificateClient([CertificatePage(null, "ec")], new() { ["ec"] = Certificate("ec", EcCertificate) });

        var result = await ReadAsync(client);

        var algorithm = Assert.Single(result.Assets).Algorithms[0].Algorithm;
        Assert.Equal("EC-P-256", algorithm.Name);
        Assert.Equal(QuantumSafety.Vulnerable, algorithm.Safety);
    }

    [Fact]
    public async Task A_list_that_fails_at_once_with_403_skips_the_vault_and_requests_no_certificate()
    {
        var client = new FakeCertificateClient([new FakePage<CertificateProperties>([], Failure: Failure(403, "ForbiddenByRbac"))]);

        var result = await ReadAsync(client);

        var skipped = Assert.Single(result.Skipped);
        Assert.Equal(new SkippedResource { ProviderName = ProviderName, ResourceId = ArmId, ResourceType = VaultType, Reason = SkipReason.Forbidden, ErrorCode = "ForbiddenByRbac" }, skipped);
        Assert.False(result.Completed);
        Assert.Empty(client.Requested);
    }

    [Fact]
    public async Task A_list_that_fails_on_its_second_page_still_reads_the_first_page_and_skips_the_vault_once()
    {
        var client = new FakeCertificateClient(
            [CertificatePage("next", "first", "second"), new FakePage<CertificateProperties>([], Failure: Failure(403))],
            new() { ["first"] = Certificate("first", RsaCertificate), ["second"] = Certificate("second", RsaCertificate) });

        var result = await ReadAsync(client);

        Assert.Equal(["first", "second"], result.Assets.Select(asset => asset.Name));
        Assert.Equal(VaultType, Assert.Single(result.Skipped).ResourceType);
        Assert.False(result.Completed);
    }

    [Fact]
    public async Task A_certificate_that_cannot_be_read_is_skipped_by_itself_and_the_others_are_read()
    {
        var client = new FakeCertificateClient(
            [CertificatePage(null, "first", "denied", "gone", "last")],
            new() { ["first"] = Certificate("first", RsaCertificate), ["last"] = Certificate("last", RsaCertificate) },
            new() { ["denied"] = Failure(403), ["gone"] = Failure(404) });

        var result = await ReadAsync(client);

        Assert.Equal(["first", "last"], result.Assets.Select(asset => asset.Name));
        Assert.Equal(
            [
                ("https://" + Host + "/certificates/denied", CertificateType, SkipReason.Forbidden, "Http403"),
                ("https://" + Host + "/certificates/gone", CertificateType, SkipReason.NotFound, "Http404"),
            ],
            result.Skipped.Select(entry => (entry.ResourceId, entry.ResourceType, entry.Reason, entry.ErrorCode)));
        Assert.True(result.Completed);
    }

    [Fact]
    public async Task A_certificate_that_answers_429_skips_the_vault_as_throttled_and_stops_reading()
    {
        var client = new FakeCertificateClient(
            [CertificatePage(null, "first", "slow", "later")],
            new() { ["first"] = Certificate("first", RsaCertificate), ["later"] = Certificate("later", RsaCertificate) },
            new() { ["slow"] = Failure(429) });

        var result = await ReadAsync(client);

        Assert.Equal(["first", "slow"], client.Requested);
        Assert.Equal("first", Assert.Single(result.Assets).Name);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal((ArmId, VaultType, SkipReason.Throttled), (skipped.ResourceId, skipped.ResourceType, skipped.Reason));
        Assert.False(result.Completed);
    }

    [Fact]
    public async Task A_name_listed_twice_in_different_casing_is_requested_once()
    {
        var client = new FakeCertificateClient(
            [CertificatePage("next", "Alpha"), CertificatePage(null, "alpha")],
            new() { ["Alpha"] = Certificate("Alpha", RsaCertificate) });

        var result = await ReadAsync(client);

        Assert.Equal(["Alpha"], client.Requested);
        Assert.Single(result.Assets);
        Assert.True(result.Completed);
    }

    [Fact]
    public async Task A_name_that_is_not_a_valid_certificate_name_is_skipped_without_a_request_and_its_text_is_not_reported()
    {
        var invalid = "bad name" + (char)27 + "[31m";
        var client = new FakeCertificateClient([CertificatePage(null, invalid)]);

        var result = await ReadAsync(client);

        var skipped = Assert.Single(result.Skipped);
        Assert.Equal(new SkippedResource { ProviderName = ProviderName, ResourceId = "https://" + Host + "/certificates", ResourceType = CertificateType, Reason = SkipReason.Unsupported, ErrorCode = "InvalidCertificateName" }, skipped);
        Assert.DoesNotContain("bad name", skipped.ResourceId, StringComparison.Ordinal);
        Assert.Empty(client.Requested);
    }

    [Fact]
    public async Task The_names_issuers_and_contacts_are_skipped_as_reserved_without_a_request()
    {
        var client = new FakeCertificateClient([CertificatePage(null, "issuers", "Contacts")]);

        var result = await ReadAsync(client);

        Assert.Equal(
            [("https://" + Host + "/certificates/issuers", SkipReason.Unsupported, "ReservedCertificateName"), ("https://" + Host + "/certificates/Contacts", SkipReason.Unsupported, "ReservedCertificateName")],
            result.Skipped.Select(entry => (entry.ResourceId, entry.Reason, entry.ErrorCode)));
        Assert.Empty(client.Requested);
    }

    [Fact]
    public async Task A_certificate_without_content_is_skipped_as_no_certificate_content()
    {
        var client = new FakeCertificateClient([CertificatePage(null, "empty")], new() { ["empty"] = Certificate("empty", null) });

        var result = await ReadAsync(client);

        Assert.Empty(result.Assets);
        Assert.Equal("NoCertificateContent", Assert.Single(result.Skipped).ErrorCode);
        Assert.True(result.Completed);
    }

    [Fact]
    public async Task Content_that_is_not_a_certificate_is_skipped_as_unreadable()
    {
        var client = new FakeCertificateClient([CertificatePage(null, "junk")], new() { ["junk"] = Certificate("junk", [1, 2, 3, 4]) });

        var result = await ReadAsync(client);

        Assert.Empty(result.Assets);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal((SkipReason.Unsupported, "UnreadableCertificate"), (skipped.Reason, skipped.ErrorCode));
    }

    [Fact]
    public async Task A_continuation_token_that_repeats_ends_the_list_but_the_names_so_far_are_read()
    {
        var client = new FakeCertificateClient(
            [CertificatePage("same", "first"), CertificatePage("same", "second"), CertificatePage(null, "never")],
            new() { ["first"] = Certificate("first", RsaCertificate), ["second"] = Certificate("second", RsaCertificate) });

        var result = await ReadAsync(client);

        Assert.Equal(["first", "second"], client.Requested);
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal((VaultType, SkipReason.Error, "RepeatedPagingLink"), (skipped.ResourceType, skipped.Reason, skipped.ErrorCode));
        Assert.False(result.Completed);
    }

    [Fact]
    public async Task A_list_longer_than_the_maximum_ends_as_too_long_and_reads_the_first_names()
    {
        var client = new FakeCertificateClient(
            [CertificatePage(null, "first", "second", "third")],
            new() { ["first"] = Certificate("first", RsaCertificate), ["second"] = Certificate("second", RsaCertificate) });

        var result = await ReadAsync(client, maxListed: 2);

        Assert.Equal(["first", "second"], client.Requested);
        Assert.Equal("ListTooLong", Assert.Single(result.Skipped).ErrorCode);
        Assert.False(result.Completed);
    }

    [Fact]
    public async Task A_token_that_is_already_cancelled_throws()
    {
        using var source = new CancellationTokenSource();
        await source.CancelAsync();
        var client = new FakeCertificateClient([CertificatePage(null, "first")]);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ReadAsync(client, cancellationToken: source.Token));
        Assert.Empty(client.Requested);
    }

    [Fact]
    public async Task A_caller_that_cancels_while_a_request_fails_with_a_known_failure_gets_the_cancellation_and_not_a_skipped_entry()
    {
        using var source = new CancellationTokenSource();
        var client = new FakeCertificateClient([CertificatePage(null, "first")], failures: new() { ["first"] = Failure(403) })
        {
            OnRequest = _ => source.Cancel(),
        };

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ReadAsync(client, cancellationToken: source.Token));
    }

    private static Task<VaultReadResult> ReadAsync(FakeCertificateClient client, int maxListed = 100, CancellationToken? cancellationToken = null) =>
        new KeyVaultCertificateReader(_ => client, ProviderName, maxListed).ReadAsync(Vault, NullLogger.Instance, cancellationToken ?? TestContext.Current.CancellationToken);

    private static byte[] Make(AsymmetricAlgorithm key)
    {
        using (key)
        {
            var subject = new X500DistinguishedName("CN=example-certificate");
            CertificateRequest request = key switch
            {
                RSA rsa => new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
                ECDsa ecdsa => new CertificateRequest(subject, ecdsa, HashAlgorithmName.SHA256),
                _ => throw new InvalidOperationException("Not a key of the tests."),
            };

            using var certificate = request.CreateSelfSigned(NotBefore, NotBefore.AddYears(1));
            return certificate.RawData;
        }
    }
}

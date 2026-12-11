// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Security.KeyVault.Keys;

using Microsoft.Extensions.Logging.Abstractions;

using QDay.Azure.Internal;
using QDay.Core.Model;

using static QDay.Azure.Tests.KeyVaultTestData;

namespace QDay.Azure.Tests;

public class KeyVaultKeyReaderTests
{
    private const string KeysType = "Microsoft.KeyVault/vaults/keys";

    [Fact]
    public async Task An_rsa_key_and_an_elliptic_curve_key_are_read_into_assets()
    {
        var client = new FakeKeyClient(
            [KeyPage(null, "rsa", "ec")],
            new()
            {
                ["rsa"] = Key("rsa", KeyType.Rsa, new byte[256].Select(_ => (byte)0xFF).ToArray(), null, "sign"),
                ["ec"] = Key("ec", KeyType.Ec, null, KeyCurveName.P256, "verify"),
            });

        var result = await ReadAsync(client);

        Assert.True(result.Completed);
        Assert.Empty(result.Skipped);
        Assert.Equal(["rsa", "ec"], result.Assets.Select(asset => asset.Name));
        Assert.Equal(["RSA-2048", "EC-P-256"], result.Assets.Select(asset => asset.Algorithms[0].Algorithm.Name));
        Assert.Equal("https://" + Host + "/keys/rsa", result.Assets[0].Location.ResourceId);
        Assert.Equal((KeysType, ArmId), (result.Assets[0].Location.ResourceType, result.Assets[0].Location.ParentResourceId));
    }

    [Fact]
    public async Task A_key_that_the_list_marks_as_managed_is_counted_and_not_requested()
    {
        var client = new FakeKeyClient(
            [new FakePage<KeyProperties>([KeyName("backs-certificate", managed: true), KeyName("plain", managed: false)])],
            new() { ["plain"] = Key("plain", KeyType.Ec, null, KeyCurveName.P256) });

        var result = await ReadAsync(client);

        Assert.Equal(["plain"], client.Requested);
        Assert.Equal(1, result.CertificateKeysSkipped);
        Assert.Equal("plain", Assert.Single(result.Assets).Name);
    }

    [Fact]
    public async Task A_list_that_fails_with_403_skips_the_keys_of_the_vault_under_the_vault_resource_id()
    {
        var client = new FakeKeyClient([new FakePage<KeyProperties>([], Failure: Failure(403, "ForbiddenByRbac"))]);

        var result = await ReadAsync(client);

        Assert.Equal(new SkippedResource { ProviderName = ProviderName, ResourceId = ArmId, ResourceType = KeysType, Reason = SkipReason.Forbidden, ErrorCode = "ForbiddenByRbac" }, Assert.Single(result.Skipped));
        Assert.False(result.Completed);
    }

    [Fact]
    public async Task A_key_that_answers_404_is_skipped_by_itself_and_the_others_are_read()
    {
        var client = new FakeKeyClient(
            [KeyPage(null, "first", "gone", "last")],
            new() { ["first"] = Key("first", KeyType.Ec, null, KeyCurveName.P256), ["last"] = Key("last", KeyType.Ec, null, KeyCurveName.P256) },
            new() { ["gone"] = Failure(404) });

        var result = await ReadAsync(client);

        Assert.Equal(["first", "last"], result.Assets.Select(asset => asset.Name));
        var skipped = Assert.Single(result.Skipped);
        Assert.Equal(("https://" + Host + "/keys/gone", SkipReason.NotFound), (skipped.ResourceId, skipped.Reason));
        Assert.True(result.Completed);
    }

    [Fact]
    public async Task A_key_that_answers_429_stops_the_reading()
    {
        var client = new FakeKeyClient(
            [KeyPage(null, "slow", "later")],
            new() { ["later"] = Key("later", KeyType.Ec, null, KeyCurveName.P256) },
            new() { ["slow"] = Failure(429) });

        var result = await ReadAsync(client);

        Assert.Equal(["slow"], client.Requested);
        Assert.Equal((ArmId, SkipReason.Throttled), (Assert.Single(result.Skipped).ResourceId, result.Skipped[0].Reason));
        Assert.False(result.Completed);
    }

    [Fact]
    public async Task A_name_that_is_not_a_valid_key_name_is_skipped_without_a_request()
    {
        var client = new FakeKeyClient([KeyPage(null, "bad/name")]);

        var result = await ReadAsync(client);

        var skipped = Assert.Single(result.Skipped);
        Assert.Equal(("https://" + Host + "/keys", SkipReason.Unsupported, "InvalidKeyName"), (skipped.ResourceId, skipped.Reason, skipped.ErrorCode));
        Assert.Empty(client.Requested);
    }

    [Fact]
    public async Task A_key_without_key_material_is_skipped_as_no_key_content()
    {
        var client = new FakeKeyClient([KeyPage(null, "hollow")], new() { ["hollow"] = KeyModelFactory.KeyVaultKey(KeyName("hollow", managed: false), null!) });

        var result = await ReadAsync(client);

        Assert.Empty(result.Assets);
        Assert.Equal("NoKeyContent", Assert.Single(result.Skipped).ErrorCode);
    }

    private static Task<VaultKeyReadResult> ReadAsync(FakeKeyClient client) =>
        new KeyVaultKeyReader(_ => client, ProviderName).ReadAsync(Vault, NullLogger.Instance, TestContext.Current.CancellationToken);
}

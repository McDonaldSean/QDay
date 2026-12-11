// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Security.KeyVault.Keys;

using QDay.Azure.Internal;
using QDay.Core.Algorithms;
using QDay.Core.Model;

using static QDay.Azure.Tests.KeyVaultTestData;

namespace QDay.Azure.Tests;

public class KeyVaultKeyAssetsTests
{
    private static readonly AssetLocation Location = new()
    {
        ProviderId = "azure",
        ResourceId = "https://" + Host + "/keys/example",
        ResourceType = "Microsoft.KeyVault/vaults/keys",
    };

    [Theory]
    [InlineData("RSA", 256, "RSA-2048")]
    [InlineData("RSA", 384, "RSA-3072")]
    [InlineData("RSA", 512, "RSA-4096")]
    [InlineData("RSA-HSM", 256, "RSA-2048")]
    public void An_rsa_key_is_named_by_the_bit_length_of_its_modulus_and_is_vulnerable(string keyType, int modulusBytes, string expected)
    {
        var modulus = new byte[modulusBytes];
        Array.Fill(modulus, (byte)0xFF);

        var algorithm = Create(keyType, modulus, null).Algorithms[0].Algorithm;

        Assert.Equal((expected, QuantumSafety.Vulnerable), (algorithm.Name, algorithm.Safety));
    }

    [Theory]
    [InlineData("EC", "P-256", "EC-P-256")]
    [InlineData("EC", "P-384", "EC-P-384")]
    [InlineData("EC", "P-521", "EC-P-521")]
    [InlineData("EC", "P-256K", "EC-secp256k1")]
    [InlineData("EC-HSM", "P-256", "EC-P-256")]
    public void An_elliptic_curve_key_is_named_by_its_curve_and_is_vulnerable(string keyType, string curve, string expected)
    {
        var algorithm = Create(keyType, null, new KeyCurveName(curve)).Algorithms[0].Algorithm;

        Assert.Equal((expected, QuantumSafety.Vulnerable), (algorithm.Name, algorithm.Safety));
    }

    [Fact]
    public void A_symmetric_key_is_unknown_under_its_key_type_and_has_no_oid()
    {
        foreach (var keyType in new[] { "oct", "oct-HSM" })
        {
            var algorithm = Create(keyType, null, null).Algorithms[0].Algorithm;

            Assert.Equal((keyType, QuantumSafety.Unknown), (algorithm.Name, algorithm.Safety));
            Assert.Null(algorithm.Oid);
        }
    }

    [Fact]
    public void A_key_without_a_key_type_is_named_unknown()
    {
        var key = KeyModelFactory.KeyVaultKey(KeyName("example", managed: false), Jwk(default, null, null));

        var algorithm = KeyVaultKeyAssets.Create(key, "example", Location).Algorithms[0].Algorithm;

        Assert.Equal(("unknown", QuantumSafety.Unknown), (algorithm.Name, algorithm.Safety));
    }

    [Theory]
    [InlineData("wrapKey", AlgorithmRole.KeyWrap)]
    [InlineData("decrypt", AlgorithmRole.Encryption)]
    [InlineData("verify", AlgorithmRole.Signature)]
    [InlineData("import", AlgorithmRole.Unknown)]
    [InlineData("sign,wrapKey", AlgorithmRole.KeyWrap)]
    public void The_one_use_of_a_key_comes_from_its_operations_with_wrapping_first(string operations, AlgorithmRole expected)
    {
        var asset = Create("EC", null, KeyCurveName.P256, operations.Split(','));

        Assert.Equal(expected, Assert.Single(asset.Algorithms).Role);
    }

    [Fact]
    public void Every_operation_is_kept_in_the_operations_property()
    {
        var asset = Create("EC", null, KeyCurveName.P256, "wrapKey", "sign", "encrypt");

        Assert.Equal("wrapKey,sign,encrypt", asset.Properties["azure.keyVault.operations"]);
    }

    [Fact]
    public void The_key_type_state_version_and_times_are_set_as_properties()
    {
        var created = new DateTimeOffset(2026, 3, 4, 5, 6, 7, TimeSpan.FromHours(2));
        var properties = KeyModelFactory.KeyProperties(new Uri("https://" + Host + "/keys/example"), VaultUri, "example", VersionId, false, created, null, null);
        properties.Enabled = true;
        var key = KeyModelFactory.KeyVaultKey(properties, Jwk(KeyType.EcHsm, null, KeyCurveName.P256));

        var asset = KeyVaultKeyAssets.Create(key, "example", Location);

        Assert.Equal(
            new Dictionary<string, string>
            {
                ["azure.keyVault.enabled"] = "true",
                ["azure.keyVault.keyType"] = "EC-HSM",
                ["azure.keyVault.hsm"] = "true",
                ["azure.keyVault.version"] = VersionId,
                ["azure.keyVault.created"] = "2026-03-04T03:06:07Z",
            },
            asset.Properties.ToDictionary(pair => pair.Key, pair => pair.Value));
        Assert.Equal((CryptoAssetKind.Key, "example", Location.ResourceId), (asset.Kind, asset.Name, asset.Id));
    }

    private static CryptoAsset Create(string keyType, byte[]? modulus, KeyCurveName? curve, params string[] operations) =>
        KeyVaultKeyAssets.Create(Key("example", new KeyType(keyType), modulus, curve, operations), "example", Location);
}

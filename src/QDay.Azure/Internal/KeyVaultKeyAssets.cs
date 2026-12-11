// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Numerics;

using Azure.Security.KeyVault.Keys;

using QDay.Core.Algorithms;
using QDay.Core.Model;

namespace QDay.Azure.Internal;

/// <summary>
/// Turns a Key Vault key that was read into a <see cref="CryptoAsset"/> of kind <see cref="CryptoAssetKind.Key"/>. Only the public part of the key is looked at.
/// <para>
/// The algorithm comes from the key type: <c>RSA</c> and <c>RSA-HSM</c> are an RSA key of the bit length of the modulus, <c>EC</c> and <c>EC-HSM</c> are an elliptic-curve key on the curve
/// the service names. Anything else (another key type, an RSA key without a modulus, an elliptic-curve key without a curve) is an algorithm that QDay does not recognise, named with the key
/// type as the service gives it when that is a short plain token and <c>unknown</c> otherwise, so that it is never called safe and the rule for an unrecognised algorithm reports it.
/// </para>
/// <para>
/// A key has exactly one use, the most exposed one of what it may do, because one key is one thing to migrate: <see cref="AlgorithmRole.KeyWrap"/> when the key may wrap or unwrap keys,
/// else <see cref="AlgorithmRole.Encryption"/> when it may encrypt or decrypt, else <see cref="AlgorithmRole.Signature"/> when it may sign or verify, else <see cref="AlgorithmRole.Unknown"/>.
/// Every permitted operation stays in the property <c>azure.keyVault.operations</c>, so the inventory loses nothing.
/// </para>
/// <para>
/// Text that the service gave and that ends up in the asset (the key type, the curve, the operations) is kept only when it is a short plain token (ASCII letters, digits, <c>-</c> and <c>_</c>); the version only when it is
/// 32 hexadecimal digits. A time is written in UTC as <c>yyyy-MM-ddTHH:mm:ssZ</c> with the invariant culture, the form the reports use for the times of a certificate.
/// </para>
/// </summary>
internal static class KeyVaultKeyAssets
{
    private const int MaxTokenLength = 32;
    private const int MaxOperations = 16;
    private const string UnknownName = "unknown";
    private const string TimeFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'";

    /// <summary>Builds the asset of a key.</summary>
    /// <param name="key">The key, as <c>GetKeyAsync</c> returned it.</param>
    /// <param name="name">The name of the key. It is already checked to be a valid key name.</param>
    /// <param name="location">Where the key was found. Its resource ID becomes the ID of the asset.</param>
    /// <returns>The asset, with its algorithm uses and its properties.</returns>
    public static CryptoAsset Create(KeyVaultKey key, string name, AssetLocation location)
    {
        var jwk = key.Key;
        var keyType = Token(jwk?.KeyType.ToString());
        var operations = ReadOperations(jwk);

        return new CryptoAsset
        {
            Id = location.ResourceId,
            Kind = CryptoAssetKind.Key,
            Name = name,
            Location = location,
            Algorithms = UsesOf(ReadAlgorithm(jwk, keyType), operations),
            Properties = ReadProperties(key.Properties, keyType, operations),
        };
    }

    private static CryptoAlgorithm ReadAlgorithm(JsonWebKey? jwk, string? keyType)
    {
        if (jwk is not null && keyType is not null)
        {
            var type = jwk.KeyType;
            if (type == KeyType.Rsa || type == KeyType.RsaHsm)
            {
                if (ModulusBits(jwk.N) is { } bits)
                {
                    return AlgorithmCatalog.Rsa(bits);
                }
            }
            else if ((type == KeyType.Ec || type == KeyType.EcHsm) && Token(jwk.CurveName?.ToString()) is { } curve)
            {
                return AlgorithmCatalog.EllipticCurve(curve);
            }
        }

        // The name is a plain token or the word unknown, so it can hold no OID: nothing in the table of public keys is matched by it.
        return AlgorithmCatalog.FromPublicKeyOid(keyType ?? UnknownName);
    }

    // The bit length of the modulus, without the zero bytes that may lead it. A modulus that is missing or all zero has none.
    private static int? ModulusBits(byte[]? modulus)
    {
        if (modulus is null)
        {
            return null;
        }

        var first = Array.FindIndex(modulus, static b => b != 0);
        if (first < 0)
        {
            return null;
        }

        return checked(((modulus.Length - first - 1) * 8) + (int)BitOperations.Log2(modulus[first]) + 1);
    }

    private static List<string> ReadOperations(JsonWebKey? jwk)
    {
        var operations = new List<string>();
        if (jwk?.KeyOps is not { } ops)
        {
            return operations;
        }

        foreach (var operation in ops)
        {
            if (operations.Count < MaxOperations && Token(operation.ToString()) is { } text && !operations.Contains(text, StringComparer.Ordinal))
            {
                operations.Add(text);
            }
        }

        return operations;
    }

    // One use, the most exposed: wrapping (data wrapped today can be recorded now and decrypted later), then encryption, then signing.
    private static List<AlgorithmUse> UsesOf(CryptoAlgorithm algorithm, List<string> operations)
    {
        var role = AlgorithmRole.Unknown;
        if (Allows(operations, KeyOperation.WrapKey, KeyOperation.UnwrapKey))
        {
            role = AlgorithmRole.KeyWrap;
        }
        else if (Allows(operations, KeyOperation.Encrypt, KeyOperation.Decrypt))
        {
            role = AlgorithmRole.Encryption;
        }
        else if (Allows(operations, KeyOperation.Sign, KeyOperation.Verify))
        {
            role = AlgorithmRole.Signature;
        }

        return [new AlgorithmUse { Algorithm = algorithm, Role = role }];
    }

    private static bool Allows(List<string> operations, KeyOperation first, KeyOperation second) =>
        operations.Contains(first.ToString(), StringComparer.Ordinal) || operations.Contains(second.ToString(), StringComparer.Ordinal);

    private static Dictionary<string, string> ReadProperties(KeyProperties properties, string? keyType, List<string> operations)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);

        if (properties.Enabled is { } enabled)
        {
            result["azure.keyVault.enabled"] = enabled.ToString(CultureInfo.InvariantCulture).ToLowerInvariant();
        }

        if (keyType is not null)
        {
            result["azure.keyVault.keyType"] = keyType;
            result["azure.keyVault.hsm"] = keyType.EndsWith("-HSM", StringComparison.OrdinalIgnoreCase) ? "true" : "false";
        }

        if (operations.Count > 0)
        {
            result["azure.keyVault.operations"] = string.Join(',', operations);
        }

        // The version comes from the service and ends up in the asset: it is left out unless it has the expected shape.
        if (properties.Version is { } version && VaultNames.IsValidCertificateVersion(version))
        {
            result["azure.keyVault.version"] = version;
        }

        AddTime(result, "azure.keyVault.created", properties.CreatedOn);
        AddTime(result, "azure.keyVault.updated", properties.UpdatedOn);
        AddTime(result, "azure.keyVault.notBefore", properties.NotBefore);
        AddTime(result, "azure.keyVault.expires", properties.ExpiresOn);

        return result;
    }

    private static void AddTime(Dictionary<string, string> properties, string name, DateTimeOffset? value)
    {
        if (value is { } time)
        {
            properties[name] = time.UtcDateTime.ToString(TimeFormat, CultureInfo.InvariantCulture);
        }
    }

    // Returns the text when it is 1 to 32 ASCII letters, digits, hyphens or underscores, and null otherwise (also for a missing value).
    private static string? Token(string? text)
    {
        if (string.IsNullOrEmpty(text) || text.Length > MaxTokenLength)
        {
            return null;
        }

        foreach (var c in text)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_'))
            {
                return null;
            }
        }

        return text;
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure;
using Azure.Security.KeyVault.Certificates;
using Azure.Security.KeyVault.Keys;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>One page of a list that a fake client gives: its values and its continuation token, or the exception to throw when the list reaches it.</summary>
/// <typeparam name="T">The type of the listed items.</typeparam>
/// <param name="Values">The items of the page.</param>
/// <param name="Next">The continuation token of the page.</param>
/// <param name="Failure">When set, the list throws this at that page instead of giving it.</param>
internal sealed record FakePage<T>(IReadOnlyList<T> Values, string? Next = null, Exception? Failure = null);

/// <summary>Makes the pageable of a fake client. The SDK's own <c>AsyncPageable.FromPages</c> does the paging, so no HTTP is involved.</summary>
internal static class FakePageable
{
    public static AsyncPageable<T> Of<T>(IReadOnlyList<FakePage<T>> pages) where T : notnull => AsyncPageable<T>.FromPages(Enumerate(pages));

    private static IEnumerable<Page<T>> Enumerate<T>(IReadOnlyList<FakePage<T>> pages) where T : notnull
    {
        foreach (var page in pages)
        {
            if (page.Failure is not null)
            {
                throw page.Failure;
            }

            yield return Page<T>.FromValues(page.Values, page.Next, null!);
        }
    }
}

/// <summary>A certificate client that answers from values written in the test. It never touches the network.</summary>
internal sealed class FakeCertificateClient : CertificateClient
{
    private readonly IReadOnlyList<FakePage<CertificateProperties>> _pages;
    private readonly Dictionary<string, KeyVaultCertificateWithPolicy> _certificates;
    private readonly Dictionary<string, Exception> _failures;

    public FakeCertificateClient(
        IReadOnlyList<FakePage<CertificateProperties>> pages,
        Dictionary<string, KeyVaultCertificateWithPolicy>? certificates = null,
        Dictionary<string, Exception>? failures = null)
    {
        _pages = pages;
        _certificates = certificates ?? [];
        _failures = failures ?? [];
    }

    /// <summary>Gets the names that were asked for, in order.</summary>
    public List<string> Requested { get; } = [];

    /// <summary>Gets the <c>includePending</c> value of the list request, or null when the list was not requested.</summary>
    public bool? IncludePending { get; private set; }

    /// <summary>Gets or sets what runs when a name is asked for, before the answer.</summary>
    public Action<string>? OnRequest { get; set; }

    public override AsyncPageable<CertificateProperties> GetPropertiesOfCertificatesAsync(bool includePending = false, CancellationToken cancellationToken = default)
    {
        IncludePending = includePending;
        return FakePageable.Of(_pages);
    }

    public override Task<Response<KeyVaultCertificateWithPolicy>> GetCertificateAsync(string certificateName, CancellationToken cancellationToken = default)
    {
        Requested.Add(certificateName);
        OnRequest?.Invoke(certificateName);
        if (_failures.TryGetValue(certificateName, out var failure))
        {
            throw failure;
        }

        return Task.FromResult(Response.FromValue(_certificates[certificateName], null!));
    }
}

/// <summary>A key client that answers from values written in the test. It never touches the network.</summary>
internal sealed class FakeKeyClient : KeyClient
{
    private readonly IReadOnlyList<FakePage<KeyProperties>> _pages;
    private readonly Dictionary<string, KeyVaultKey> _keys;
    private readonly Dictionary<string, Exception> _failures;

    public FakeKeyClient(
        IReadOnlyList<FakePage<KeyProperties>> pages,
        Dictionary<string, KeyVaultKey>? keys = null,
        Dictionary<string, Exception>? failures = null)
    {
        _pages = pages;
        _keys = keys ?? [];
        _failures = failures ?? [];
    }

    /// <summary>Gets the names that were asked for, in order.</summary>
    public List<string> Requested { get; } = [];

    public override AsyncPageable<KeyProperties> GetPropertiesOfKeysAsync(CancellationToken cancellationToken = default) => FakePageable.Of(_pages);

    public override Task<Response<KeyVaultKey>> GetKeyAsync(string name, string? version = null, CancellationToken cancellationToken = default)
    {
        Requested.Add(name);
        if (_failures.TryGetValue(name, out var failure))
        {
            throw failure;
        }

        return Task.FromResult(Response.FromValue(_keys[name], null!));
    }
}

/// <summary>Values for the reader tests, written here and not taken from a service.</summary>
internal static class KeyVaultTestData
{
    public const string Host = "example-vault.vault.azure.net";
    public const string ProviderName = "test-provider";
    public const string ArmId = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/example-group/providers/Microsoft.KeyVault/vaults/example-vault";
    public const string VersionId = "0123456789abcdef0123456789abcdef";

    public static readonly Uri VaultUri = new("https://" + Host + "/");

    public static VaultToRead Vault { get; } = new()
    {
        VaultUri = VaultUri,
        ScopeId = "00000000-0000-0000-0000-000000000001",
        ArmId = ArmId,
        TenantId = "00000000-0000-0000-0000-000000000002",
        Location = "westus",
    };

    public static FakePage<CertificateProperties> CertificatePage(string? next, params string[] names) =>
        new([.. names.Select(CertificateName)], next);

    public static CertificateProperties CertificateName(string name) =>
        CertificateModelFactory.CertificateProperties(new Uri("https://" + Host + "/certificates/" + name), name, VaultUri, VersionId, null, null, null, null, null, null);

    public static KeyVaultCertificateWithPolicy Certificate(string name, byte[]? cer) =>
        CertificateModelFactory.KeyVaultCertificateWithPolicy(CertificateName(name), null, null, cer, null);

    public static FakePage<KeyProperties> KeyPage(string? next, params string[] names) =>
        new([.. names.Select(name => KeyName(name, managed: false))], next);

    public static KeyProperties KeyName(string name, bool managed) =>
        KeyModelFactory.KeyProperties(new Uri("https://" + Host + "/keys/" + name), VaultUri, name, VersionId, managed, null, null, null);

    public static KeyVaultKey Key(string name, KeyType keyType, byte[]? modulus = null, KeyCurveName? curve = null, params string[] operations) =>
        KeyModelFactory.KeyVaultKey(KeyName(name, managed: false), Jwk(keyType, modulus, curve, operations));

    public static JsonWebKey Jwk(KeyType keyType, byte[]? modulus, KeyCurveName? curve, params string[] operations) =>
        KeyModelFactory.JsonWebKey(keyType, null!, operations.Select(operation => new KeyOperation(operation)), curve, null!, null!, null!, null!, null!, modulus!, null!, null!, null!, null!, null!, null!);

    public static RequestFailedException Failure(int status, string? code = null) => new(status, "made-up message", code, null);
}

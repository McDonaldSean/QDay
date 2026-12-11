// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Azure.Internal;

namespace QDay.Azure;

/// <summary>
/// A Key Vault. <see cref="AzureKeyVaultScanner.GetKeyVaultsAsync"/> returns one for every vault of a subscription, with what Resource Graph knows about it;
/// <see cref="FromUri"/> makes one from a vault URI you already have, and then only <see cref="Name"/> and <see cref="VaultUri"/> are filled in.
/// </summary>
public sealed record AzureKeyVault
{
    /// <summary>Gets the vault name, the first label of its host name.</summary>
    public required string Name { get; init; }

    /// <summary>Gets the vault URI, <c>https://{name}.{suffix}/</c> for the vault suffix of the environment, which is <c>vault.azure.net</c> in the public cloud unless <c>KeyVaultDnsSuffix</c> is set. It is <see langword="null"/> when the service gave no usable vault URI, for example a URI that is not under that suffix.</summary>
    public Uri? VaultUri { get; init; }

    /// <summary>Gets the Resource Manager ID of the vault. It is <see langword="null"/> when the vault was made from a URI.</summary>
    public string? ResourceId { get; init; }

    /// <summary>Gets the ID of the subscription that holds the vault, in lower case, when known.</summary>
    public string? SubscriptionId { get; init; }

    /// <summary>Gets the name of the resource group that holds the vault, when known.</summary>
    public string? ResourceGroup { get; init; }

    /// <summary>Gets the Azure region of the vault, when known.</summary>
    public string? Location { get; init; }

    /// <summary>Gets the ID of the tenant of the vault, when known.</summary>
    public string? TenantId { get; init; }

    /// <summary>Gets a value indicating whether the vault uses Azure role-based access control (<see langword="true"/>) or access policies (<see langword="false"/>), when known.</summary>
    public bool? UsesRbacAuthorization { get; init; }

    /// <summary>Gets the public network access setting, <c>Enabled</c> or <c>Disabled</c>, when known.</summary>
    public string? PublicNetworkAccess { get; init; }

    /// <summary>Gets the default action of the vault firewall, <c>Allow</c> or <c>Deny</c>, when known.</summary>
    public string? NetworkDefaultAction { get; init; }

    /// <summary>Makes a vault from its URI, without looking anything up.</summary>
    /// <param name="vaultUri">
    /// The vault URI: absolute, <c>https</c>, the default port, no user information, no path beyond <c>/</c>, no query and no fragment, only ASCII characters, and a host
    /// (taken in lower case) whose first label is a valid vault name followed by at least one more label. A vault name is 3 to 24 characters of <c>a</c>-<c>z</c>, <c>0</c>-<c>9</c> and <c>-</c>, starts with a letter,
    /// ends with a letter or a digit and has no two hyphens in a row; each following label is 1 to 63 characters of <c>a</c>-<c>z</c>, <c>0</c>-<c>9</c> and <c>-</c> that neither starts nor ends with <c>-</c>, and the labels are separated by single dots, with no trailing dot. This method cannot know
    /// the DNS suffix of the environment that will be scanned, so it checks the shape only: whether the host belongs to the configured environment is decided where
    /// the settings are known, when <c>GetVulnerableCertificatesAsync</c> or <c>GetCertificatesAsync</c> is called, which throws an <see cref="ArgumentException"/> for a vault of another suffix.
    /// </param>
    /// <returns>The vault. Its <see cref="Name"/> is the first label of the host and its <see cref="VaultUri"/> is <c>https://{host}/</c>. Everything else is <see langword="null"/>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="vaultUri"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="vaultUri"/> is not the URI of a Key Vault.</exception>
    public static AzureKeyVault FromUri(Uri vaultUri)
    {
        ArgumentNullException.ThrowIfNull(vaultUri);

        if (!VaultNames.TryParseVaultUriShape(vaultUri, out var host))
        {
            throw new ArgumentException(
                "The URI is not the URI of a Key Vault. It must be absolute https on the default port, with no user information, path, query or fragment, only ASCII characters, and a host of a valid vault name followed by a DNS suffix, such as {name}.vault.azure.net.",
                nameof(vaultUri));
        }

        return new AzureKeyVault
        {
            Name = host[..host.IndexOf('.', StringComparison.Ordinal)],
            VaultUri = new Uri("https://" + host + "/"),
        };
    }
}

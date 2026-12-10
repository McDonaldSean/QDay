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

    /// <summary>Gets the vault URI, <c>https://{name}.vault.azure.net/</c> in the public cloud. It is <see langword="null"/> when the service gave no usable vault URI.</summary>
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
    /// The vault URI: <c>https</c>, the default port, no user information, no path beyond <c>/</c>, no query and no fragment, and a host of the form
    /// <c>{name}.vault.azure.net</c> (or the US Government or China suffix) with a valid vault name.
    /// </param>
    /// <returns>The vault. Its <see cref="Name"/> is the first label of the host and its <see cref="VaultUri"/> is <c>https://{host}/</c>. Everything else is <see langword="null"/>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="vaultUri"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="vaultUri"/> is not the URI of a Key Vault.</exception>
    public static AzureKeyVault FromUri(Uri vaultUri)
    {
        ArgumentNullException.ThrowIfNull(vaultUri);

        if (!VaultNames.TryParseVaultUri(vaultUri, out var host, out _))
        {
            throw new ArgumentException(
                "The URI is not the URI of a Key Vault. It must be https on the default port, with no user information, path, query or fragment, and a host of the form {name}.vault.azure.net (or the US Government or China suffix).",
                nameof(vaultUri));
        }

        return new AzureKeyVault
        {
            Name = host[..host.IndexOf('.', StringComparison.Ordinal)],
            VaultUri = new Uri("https://" + host + "/"),
        };
    }
}

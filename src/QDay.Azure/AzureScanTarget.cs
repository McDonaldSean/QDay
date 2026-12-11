// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;

using QDay.Azure.Internal;

namespace QDay.Azure;

/// <summary>
/// Something to scan: every subscription the credential can see, one subscription, one management group or one Key Vault.
/// Create one with the static members. Two targets are equal when their <see cref="Kind"/> and <see cref="Id"/> are equal.
/// </summary>
public sealed record AzureScanTarget
{
    private const int MaxManagementGroupIdLength = 90;

    private AzureScanTarget(AzureScanTargetKind kind, string? id)
    {
        Kind = kind;
        Id = id;
    }

    /// <summary>Gets the target that stands for every subscription the credential can see. It is what a scan uses when no target is given.</summary>
    public static AzureScanTarget AllSubscriptions { get; } = new(AzureScanTargetKind.AllSubscriptions, null);

    /// <summary>Gets what the target names.</summary>
    public AzureScanTargetKind Kind { get; }

    /// <summary>
    /// Gets the identifier of the target: the subscription ID in lower case, the management group ID as given, or <c>https://{host}</c>
    /// in lower case for a Key Vault. It is <see langword="null"/> for <see cref="AllSubscriptions"/>.
    /// </summary>
    public string? Id { get; }

    /// <summary>Creates a target for one subscription.</summary>
    /// <param name="subscriptionId">The subscription ID, a GUID written with hyphens and nothing around it.</param>
    /// <returns>The target. Its <see cref="Id"/> is the GUID in lower case.</returns>
    /// <exception cref="ArgumentException"><paramref name="subscriptionId"/> is not a GUID in the <c>D</c> format.</exception>
    public static AzureScanTarget Subscription(string subscriptionId)
    {
        if (!GuidText.TryNormalize(subscriptionId, out var normalized))
        {
            throw new ArgumentException("The subscription ID must be a GUID written with hyphens, such as 00000000-0000-0000-0000-000000000000.", nameof(subscriptionId));
        }

        return new AzureScanTarget(AzureScanTargetKind.Subscription, normalized);
    }

    /// <summary>Creates a target for one management group.</summary>
    /// <param name="managementGroupId">The management group ID: 1 to 90 letters, digits and the characters <c>_ ( ) . -</c>, not ending with a period.</param>
    /// <returns>The target. Its <see cref="Id"/> is the text as given.</returns>
    /// <exception cref="ArgumentException"><paramref name="managementGroupId"/> is not a valid management group ID.</exception>
    public static AzureScanTarget ManagementGroup(string managementGroupId)
    {
        if (!IsValidManagementGroupId(managementGroupId))
        {
            throw new ArgumentException(
                "The management group ID must be 1 to 90 characters from A-Z, a-z, 0-9 and _ ( ) . - and must not end with a period.",
                nameof(managementGroupId));
        }

        return new AzureScanTarget(AzureScanTargetKind.ManagementGroup, managementGroupId);
    }

    /// <summary>Creates a target for one Key Vault, which is read directly without looking it up first.</summary>
    /// <param name="vaultUri">
    /// The vault URI: absolute, <c>https</c>, the default port, no user information, no path beyond <c>/</c>, no query and no fragment, only ASCII characters, and a host
    /// (taken in lower case) whose first label is a valid vault name followed by at least one more label. A vault name is 3 to 24 characters of <c>a</c>-<c>z</c>, <c>0</c>-<c>9</c> and <c>-</c>, starts with a letter,
    /// ends with a letter or a digit and has no two hyphens in a row; each following label is 1 to 63 characters of <c>a</c>-<c>z</c>, <c>0</c>-<c>9</c> and <c>-</c> that neither starts nor ends with <c>-</c>, and the labels are separated by single dots, with no trailing dot. This method cannot know
    /// the DNS suffix of the environment that will be scanned, so it checks the shape only: whether the host is <c>{name}</c> followed by the suffix of the configured
    /// environment is decided when the scanner or provider is created, which throws an <see cref="ArgumentException"/> for a target of another suffix.
    /// </param>
    /// <returns>The target. Its <see cref="Id"/> is <c>https://{host}</c> in lower case, without a trailing slash.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="vaultUri"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="vaultUri"/> is not the URI of a Key Vault.</exception>
    public static AzureScanTarget KeyVault(Uri vaultUri)
    {
        ArgumentNullException.ThrowIfNull(vaultUri);

        if (!VaultNames.TryParseVaultUriShape(vaultUri, out var host))
        {
            throw new ArgumentException(
                "The URI is not the URI of a Key Vault. It must be absolute https on the default port, with no user information, path, query or fragment, only ASCII characters, and a host of a valid vault name followed by a DNS suffix, such as {name}.vault.azure.net.",
                nameof(vaultUri));
        }

        return new AzureScanTarget(AzureScanTargetKind.KeyVault, "https://" + host);
    }

    /// <summary>Returns a short text for logs and messages: <c>all-subscriptions</c>, <c>subscription:{id}</c>, <c>management-group:{id}</c> or <c>vault:{id}</c>.</summary>
    /// <returns>The text.</returns>
    public override string ToString() => Kind switch
    {
        AzureScanTargetKind.AllSubscriptions => "all-subscriptions",
        AzureScanTargetKind.Subscription => string.Create(CultureInfo.InvariantCulture, $"subscription:{Id}"),
        AzureScanTargetKind.ManagementGroup => string.Create(CultureInfo.InvariantCulture, $"management-group:{Id}"),
        AzureScanTargetKind.KeyVault => string.Create(CultureInfo.InvariantCulture, $"vault:{Id}"),
        _ => Kind.ToString(),
    };

    private static bool IsValidManagementGroupId(string? value)
    {
        if (value is null || value.Length is 0 or > MaxManagementGroupIdLength || value[^1] == '.')
        {
            return false;
        }

        foreach (var c in value)
        {
            var allowed = char.IsAsciiLetterOrDigit(c) || c is '_' or '(' or ')' or '.' or '-';
            if (!allowed)
            {
                return false;
            }
        }

        return true;
    }
}

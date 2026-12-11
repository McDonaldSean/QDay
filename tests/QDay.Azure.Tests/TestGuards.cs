// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>Picks the read-only guard that belongs to a URL: every client has a guard of its own, built for one host.</summary>
internal static class TestGuards
{
    /// <summary>The vault host that the tests build vault guards for when the URL under test names no vault of the environment.</summary>
    public const string MainVaultName = "kv-qday-main";

    /// <summary>Tells which vault client a recorded request belongs to: a <c>*-keys-*</c> fixture to the key client, every other vault fixture to the certificate client.</summary>
    /// <param name="fixtureName">The name of the fixture.</param>
    /// <returns><see cref="AzureClientKind.KeyVaultKeys"/> or <see cref="AzureClientKind.KeyVaultCertificates"/>.</returns>
    public static AzureClientKind ClientOf(string fixtureName) =>
        fixtureName.Contains("-keys-", StringComparison.Ordinal) ? AzureClientKind.KeyVaultKeys : AzureClientKind.KeyVaultCertificates;

    /// <summary>Returns the other vault client: the key client for the certificate client and the certificate client for the key client.</summary>
    /// <param name="client">A vault client.</param>
    /// <returns>The other one.</returns>
    public static AzureClientKind Other(AzureClientKind client) =>
        client == AzureClientKind.KeyVaultKeys ? AzureClientKind.KeyVaultCertificates : AzureClientKind.KeyVaultKeys;

    /// <summary>
    /// Returns the guard that belongs to the host of <paramref name="uri"/>: the Resource Manager guard for the Resource Manager host of the environment,
    /// the guard of that vault for a vault host of the environment, for the certificate client unless <paramref name="vaultClient"/> says the key client. It fails the test for any other host.
    /// </summary>
    /// <param name="environment">The environment.</param>
    /// <param name="uri">The URI.</param>
    /// <param name="vaultClient">Which vault client the guard is for, when the host is a vault host.</param>
    /// <returns>The guard.</returns>
    public static ReadOnlyGuard For(ResolvedEnvironment environment, Uri uri, AzureClientKind vaultClient = AzureClientKind.KeyVaultCertificates)
    {
        var host = uri.IdnHost;
        if (string.Equals(host, environment.ResourceManagerHost, StringComparison.Ordinal))
        {
            return ReadOnlyGuard.ForResourceManager(environment);
        }

        if (VaultNames.IsVaultHost(host, environment))
        {
            return Vault(environment, host, vaultClient);
        }

        throw new InvalidOperationException($"No client of the environment is built for the host {host}.");
    }

    /// <summary>
    /// Returns every guard that a request to <paramref name="uri"/> has to be refused by when it is refused: the guard of its host if there is one,
    /// else the Resource Manager guard and the guard of the main test vault of the environment, because neither may let a foreign host through.
    /// </summary>
    /// <param name="environment">The environment.</param>
    /// <param name="uri">The URI.</param>
    /// <param name="vaultClient">Which vault client the guards of a vault host are for.</param>
    /// <returns>The guards.</returns>
    public static IReadOnlyList<ReadOnlyGuard> ForRefusal(ResolvedEnvironment environment, Uri uri, AzureClientKind vaultClient = AzureClientKind.KeyVaultCertificates)
    {
        var host = uri.IdnHost;
        if (string.Equals(host, environment.ResourceManagerHost, StringComparison.Ordinal) || VaultNames.IsVaultHost(host, environment))
        {
            return [For(environment, uri, vaultClient)];
        }

        return [ReadOnlyGuard.ForResourceManager(environment), MainVault(environment, vaultClient)];
    }

    /// <summary>Returns the guard of the main test vault of an environment, for the certificate client unless <paramref name="vaultClient"/> says the key client.</summary>
    /// <param name="environment">The environment.</param>
    /// <param name="vaultClient">Which vault client the guard is for.</param>
    /// <returns>The guard.</returns>
    public static ReadOnlyGuard MainVault(ResolvedEnvironment environment, AzureClientKind vaultClient = AzureClientKind.KeyVaultCertificates) =>
        Vault(environment, MainVaultName + "." + environment.VaultSuffix, vaultClient);

    /// <summary>Returns the guard of one vault host for one vault client.</summary>
    /// <param name="environment">The environment.</param>
    /// <param name="host">The vault host.</param>
    /// <param name="vaultClient">Which vault client the guard is for.</param>
    /// <returns>The guard.</returns>
    public static ReadOnlyGuard Vault(ResolvedEnvironment environment, string host, AzureClientKind vaultClient) => vaultClient switch
    {
        AzureClientKind.KeyVaultKeys => ReadOnlyGuard.ForKeyVault(environment, host),
        AzureClientKind.KeyVaultCertificates => ReadOnlyGuard.ForCertificateVault(environment, host),
        _ => throw new ArgumentOutOfRangeException(nameof(vaultClient), vaultClient, "Only the two vault clients have a vault guard."),
    };
}

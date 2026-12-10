// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>Picks the read-only guard that belongs to a URL: every client has a guard of its own, built for one host.</summary>
internal static class TestGuards
{
    /// <summary>The vault host that the tests build vault guards for when the URL under test names no vault of the cloud.</summary>
    public const string MainVaultName = "kv-qday-main";

    /// <summary>
    /// Returns the guard that belongs to the host of <paramref name="uri"/>: the Resource Manager guard for the Resource Manager host of the cloud,
    /// the guard of that vault for a vault host of the cloud. It fails the test for any other host.
    /// </summary>
    /// <param name="cloud">The cloud.</param>
    /// <param name="uri">The URI.</param>
    /// <returns>The guard.</returns>
    public static ReadOnlyGuard For(AzureCloud cloud, Uri uri)
    {
        var host = uri.IdnHost;
        if (string.Equals(host, AzureEndpoints.GetResourceManagerHost(cloud), StringComparison.Ordinal))
        {
            return ReadOnlyGuard.ForResourceManager(cloud);
        }

        if (VaultNames.IsVaultHost(host, cloud))
        {
            return ReadOnlyGuard.ForVault(cloud, host);
        }

        throw new InvalidOperationException($"No client of {cloud} is built for the host {host}.");
    }

    /// <summary>
    /// Returns every guard that a request to <paramref name="uri"/> has to be refused by when it is refused: the guard of its host if there is one,
    /// else the Resource Manager guard and the guard of the main test vault of the cloud, because neither may let a foreign host through.
    /// </summary>
    /// <param name="cloud">The cloud.</param>
    /// <param name="uri">The URI.</param>
    /// <returns>The guards.</returns>
    public static IReadOnlyList<ReadOnlyGuard> ForRefusal(AzureCloud cloud, Uri uri)
    {
        var host = uri.IdnHost;
        if (string.Equals(host, AzureEndpoints.GetResourceManagerHost(cloud), StringComparison.Ordinal) || VaultNames.IsVaultHost(host, cloud))
        {
            return [For(cloud, uri)];
        }

        return [ReadOnlyGuard.ForResourceManager(cloud), MainVault(cloud)];
    }

    /// <summary>Returns the guard of the main test vault of a cloud.</summary>
    /// <param name="cloud">The cloud.</param>
    /// <returns>The guard.</returns>
    public static ReadOnlyGuard MainVault(AzureCloud cloud) =>
        ReadOnlyGuard.ForVault(cloud, MainVaultName + "." + AzureEndpoints.GetVaultSuffix(cloud));
}

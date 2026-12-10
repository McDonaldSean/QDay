// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Logging;

using QDay.Core.Model;

namespace QDay.Azure.Internal;

/// <summary>
/// The log lines of the Azure provider. None of them takes an exception, an exception message, a response body, a token or a header:
/// a service error message can hold the caller's object ID, application ID, tenant and IP address, so only a short error code is logged.
/// </summary>
internal static partial class AzureLog
{
    [LoggerMessage(EventId = 100, Level = LogLevel.Information, Message = "Discovered {VaultCount} Key Vault(s) in {SubscriptionCount} subscription(s).")]
    public static partial void VaultsDiscovered(ILogger logger, int vaultCount, int subscriptionCount);

    [LoggerMessage(EventId = 110, Level = LogLevel.Warning, Message = "Key Vault {VaultHost} was not read completely: {Reason} ({ErrorCode}).")]
    public static partial void VaultSkipped(ILogger logger, string vaultHost, SkipReason reason, string errorCode);

    [LoggerMessage(EventId = 111, Level = LogLevel.Warning, Message = "Key Vault {VaultHost} has public network access disabled, so it will still be refused from this network after a role is granted.")]
    public static partial void PublicNetworkAccessDisabled(ILogger logger, string vaultHost);

    [LoggerMessage(EventId = 112, Level = LogLevel.Warning, Message = "Resource Graph returned {DroppedCount} row(s) that could not be used and were dropped.")]
    public static partial void RowsDropped(ILogger logger, int droppedCount);

    [LoggerMessage(EventId = 120, Level = LogLevel.Debug, Message = "Certificate {CertificateName} in Key Vault {VaultHost} was skipped: {Reason} ({ErrorCode}).")]
    public static partial void CertificateSkipped(ILogger logger, string vaultHost, string certificateName, SkipReason reason, string errorCode);
}

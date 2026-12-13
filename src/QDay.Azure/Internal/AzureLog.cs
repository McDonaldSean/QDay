// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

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

    [LoggerMessage(EventId = 101, Level = LogLevel.Information, Message = "Resolved {SubscriptionCount} subscription(s).")]
    public static partial void SubscriptionsResolved(ILogger logger, int subscriptionCount);

    [LoggerMessage(EventId = 102, Level = LogLevel.Information, Message = "Discovered {GatewayCount} Application Gateway(s) in {SubscriptionCount} subscription(s).")]
    public static partial void ApplicationGatewaysDiscovered(ILogger logger, int gatewayCount, int subscriptionCount);

    [LoggerMessage(EventId = 103, Level = LogLevel.Information, Message = "Found {HostCount} host name(s) to probe for TLS key exchange; {DroppedCount} name(s) were left out.")]
    public static partial void TlsHostsDiscovered(ILogger logger, int hostCount, int droppedCount);

    [LoggerMessage(EventId = 110, Level = LogLevel.Warning, Message = "The certificates of Key Vault {VaultHost} were not read completely: {Reason} ({ErrorCode}).")]
    public static partial void VaultSkipped(ILogger logger, string vaultHost, SkipReason reason, string errorCode);

    [LoggerMessage(EventId = 111, Level = LogLevel.Warning, Message = "Key Vault {VaultHost} has public network access disabled, so it will still be refused from this network after a role is granted.")]
    public static partial void PublicNetworkAccessDisabled(ILogger logger, string vaultHost);

    [LoggerMessage(EventId = 112, Level = LogLevel.Warning, Message = "Resource Graph returned {DroppedCount} row(s) that could not be used and were dropped.")]
    public static partial void RowsDropped(ILogger logger, int droppedCount);

    [LoggerMessage(EventId = 113, Level = LogLevel.Warning, Message = "Resource Manager listed {Count} subscription(s) that could not be used and were dropped.")]
    public static partial void SubscriptionsDropped(ILogger logger, int count);

    [LoggerMessage(EventId = 114, Level = LogLevel.Warning, Message = "The list of subscriptions could not be read: a {ExceptionType} was thrown while a page was read. The page is taken as an answer that cannot be read.")]
    public static partial void SubscriptionListUnreadable(ILogger logger, string exceptionType);

    [LoggerMessage(EventId = 120, Level = LogLevel.Debug, Message = "Certificate {CertificateName} in Key Vault {VaultHost} was skipped: {Reason} ({ErrorCode}).")]
    public static partial void CertificateSkipped(ILogger logger, string vaultHost, string certificateName, SkipReason reason, string errorCode);

    [LoggerMessage(EventId = 121, Level = LogLevel.Debug, Message = "Key {KeyName} in Key Vault {VaultHost} was skipped: {Reason} ({ErrorCode}).")]
    public static partial void KeySkipped(ILogger logger, string vaultHost, string keyName, SkipReason reason, string errorCode);

    [LoggerMessage(EventId = 122, Level = LogLevel.Warning, Message = "The keys of Key Vault {VaultHost} were not read completely: {Reason} ({ErrorCode}).")]
    public static partial void KeyVaultSkipped(ILogger logger, string vaultHost, SkipReason reason, string errorCode);

    [LoggerMessage(EventId = 124, Level = LogLevel.Debug, Message = "TLS host {Host} was skipped: {Reason} ({ErrorCode}).")]
    public static partial void TlsHostSkipped(ILogger logger, string host, SkipReason reason, string errorCode);

    [LoggerMessage(EventId = 123, Level = LogLevel.Debug, Message = "Certificate {CertificateName} of Application Gateway {GatewayName} was skipped: {Reason} ({ErrorCode}).")]
    public static partial void ApplicationGatewayCertificateSkipped(ILogger logger, string gatewayName, string certificateName, SkipReason reason, string errorCode);

    [LoggerMessage(EventId = 124, Level = LogLevel.Debug, Message = "HTTPS listener {ListenerName} of Application Gateway {GatewayName} was skipped: {Reason} ({ErrorCode}).")]
    public static partial void ApplicationGatewayListenerSkipped(ILogger logger, string gatewayName, string listenerName, SkipReason reason, string errorCode);
}

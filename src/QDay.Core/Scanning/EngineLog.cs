// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Logging;

using QDay.Core.Model;

namespace QDay.Core.Scanning;

internal static partial class EngineLog
{
    [LoggerMessage(EventId = 1, Level = LogLevel.Debug, Message = "Scan started with {ProviderCount} provider(s).")]
    public static partial void ScanStarted(ILogger logger, int providerCount);

    [LoggerMessage(EventId = 2, Level = LogLevel.Debug, Message = "Provider {Provider} resolved {ScopeCount} scope(s).")]
    public static partial void ScopesResolved(ILogger logger, string provider, int scopeCount);

    [LoggerMessage(EventId = 3, Level = LogLevel.Warning, Message = "Provider {Provider} could not resolve its scopes ({ErrorType}).")]
    public static partial void ResolutionFailed(ILogger logger, string provider, string errorType);

    [LoggerMessage(EventId = 4, Level = LogLevel.Debug, Message = "Provider {Provider} failed to resolve scopes.")]
    public static partial void ResolutionFailedDetail(ILogger logger, Exception exception, string provider);

    [LoggerMessage(EventId = 5, Level = LogLevel.Warning, Message = "Analyzer {AnalyzerId} failed on {ScopeKind} {ScopeId} ({ErrorType}).")]
    public static partial void AnalyzerFailed(ILogger logger, string analyzerId, string scopeKind, string scopeId, string errorType);

    [LoggerMessage(EventId = 6, Level = LogLevel.Debug, Message = "Analyzer {AnalyzerId} failed on {ScopeKind} {ScopeId}.")]
    public static partial void AnalyzerFailedDetail(ILogger logger, Exception exception, string analyzerId, string scopeKind, string scopeId);

    [LoggerMessage(EventId = 7, Level = LogLevel.Debug, Message = "Scan finished: {Status}, {AssetCount} asset(s), {FindingCount} finding(s).")]
    public static partial void ScanFinished(ILogger logger, ScanStatus status, int assetCount, int findingCount);
}

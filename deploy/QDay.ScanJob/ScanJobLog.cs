// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using Microsoft.Extensions.Logging;

using QDay.Core.Model;

namespace QDay.ScanJob;

/// <summary>The log lines of the job. Nothing in them is a secret: the blob URIs carry no credential.</summary>
internal static partial class ScanJobLog
{
    [LoggerMessage(EventId = 1, Level = LogLevel.Information, Message = "Scan status {Status}: {Assets} assets, {Findings} findings ({ByPriority}).")]
    public static partial void Summary(ILogger logger, ScanStatus status, int assets, int findings, string byPriority);

    [LoggerMessage(EventId = 2, Level = LogLevel.Information, Message = "Report written to {Report}")]
    public static partial void ReportWritten(ILogger logger, Uri report);

    [LoggerMessage(EventId = 3, Level = LogLevel.Warning, Message = "The scan job was cancelled.")]
    public static partial void Cancelled(ILogger logger);

    // Only the type and the message: no exception object, so that nothing but text reaches the logs.
    [LoggerMessage(EventId = 4, Level = LogLevel.Error, Message = "The scan job could not run: {ExceptionType}: {Message}")]
    public static partial void Failed(ILogger logger, string exceptionType, string message);
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;

using static QDay.Reporting.Tests.JsonTestSupport;

namespace QDay.Reporting.Tests;

internal static class SarifTestSupport
{
    public static async Task<JsonDocument> WriteAsync(ScanReport report) => await WriteAndParseAsync(new SarifReportWriter(), report);

    public static JsonElement Run(JsonDocument document) => document.RootElement.GetProperty("runs")[0];

    public static JsonElement Results(JsonDocument document) => Run(document).GetProperty("results");

    public static JsonElement Invocation(JsonDocument document) => Run(document).GetProperty("invocations")[0];

    public static JsonElement Notifications(JsonDocument document) => Invocation(document).GetProperty("toolExecutionNotifications");

    public static JsonElement Rules(JsonDocument document) => Run(document).GetProperty("tool").GetProperty("driver").GetProperty("rules");

    /// <summary>The text of the notification with the given descriptor ID; the first one when there are several.</summary>
    public static string NotificationText(JsonDocument document, string descriptorId) =>
        Notifications(document).EnumerateArray()
            .First(n => n.GetProperty("descriptor").GetProperty("id").GetString() == descriptorId)
            .GetProperty("message").GetProperty("text").GetString()!;
}

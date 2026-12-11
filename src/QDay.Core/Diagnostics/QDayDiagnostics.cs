// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Diagnostics.Metrics;

using QDay.Core.Model;

namespace QDay.Core.Diagnostics;

/// <summary>The names of QDay's activity source and meter, and hooks providers use to count throttled and forbidden requests.</summary>
public static class QDayDiagnostics
{
    /// <summary>The name of the <see cref="ActivitySource"/> QDay emits activities on.</summary>
    public const string ActivitySourceName = "QDay";

    /// <summary>The name of the <see cref="Meter"/> QDay emits counters on.</summary>
    public const string MeterName = "QDay";

    internal static readonly ActivitySource ActivitySource = new(ActivitySourceName);

    private static readonly Meter Meter = new(MeterName);

    private static readonly Counter<long> AssetsCounter = Meter.CreateCounter<long>("qday.assets", description: "Assets found.");
    private static readonly Counter<long> FindingsCounter = Meter.CreateCounter<long>("qday.findings", description: "Findings produced.");
    private static readonly Counter<long> SkippedCounter = Meter.CreateCounter<long>("qday.resources.skipped", description: "Resources that could not be read.");
    private static readonly Counter<long> ThrottledCounter = Meter.CreateCounter<long>("qday.requests.throttled", description: "Requests the service throttled.");
    private static readonly Counter<long> ForbiddenCounter = Meter.CreateCounter<long>("qday.requests.forbidden", description: "Requests the service refused for lack of permission.");

    /// <summary>Counts one request that the service throttled. A provider calls it for each such answer of its service.</summary>
    /// <param name="providerName">The name of the provider that made the request.</param>
    public static void RecordThrottledRequest(string providerName) =>
        ThrottledCounter.Add(1, new KeyValuePair<string, object?>("qday.provider", providerName));

    /// <summary>Counts one request that the service refused for lack of permission. A provider calls it for each such answer of its service.</summary>
    /// <param name="providerName">The name of the provider that made the request.</param>
    public static void RecordForbiddenRequest(string providerName) =>
        ForbiddenCounter.Add(1, new KeyValuePair<string, object?>("qday.provider", providerName));

    internal static void RecordAsset(string providerName, CryptoAssetKind kind) =>
        AssetsCounter.Add(
            1,
            new KeyValuePair<string, object?>("qday.provider", providerName),
            new KeyValuePair<string, object?>("qday.asset.kind", kind.ToString()));

    internal static void RecordFinding(FindingPriority priority) =>
        FindingsCounter.Add(1, new KeyValuePair<string, object?>("qday.priority", priority.ToString()));

    internal static void RecordSkipped(string providerName, SkipReason reason) =>
        SkippedCounter.Add(
            1,
            new KeyValuePair<string, object?>("qday.provider", providerName),
            new KeyValuePair<string, object?>("qday.skip.reason", reason.ToString()));
}

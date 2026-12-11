// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;
using System.Diagnostics;

using OpenTelemetry;
using OpenTelemetry.Metrics;

namespace QDay.OpenTelemetry.Tests;

internal sealed record CollectedActivity(string Name, string TraceId, string SourceName);

internal sealed record CollectedPoint(string Instrument, long Sum, IReadOnlyDictionary<string, object?> Tags);

/// <summary>Collects the activities that end, in memory.</summary>
internal sealed class CollectingProcessor : BaseProcessor<Activity>
{
    private readonly ConcurrentQueue<CollectedActivity> _activities = new();

    public IReadOnlyList<CollectedActivity> Activities => [.. _activities];

    public IReadOnlyList<string> NamesInTrace(string traceId) =>
        [.. _activities.Where(a => a.TraceId == traceId).Select(a => a.Name).Order(StringComparer.Ordinal)];

    public override void OnEnd(Activity data) =>
        _activities.Enqueue(new CollectedActivity(data.OperationName, data.TraceId.ToHexString(), data.Source.Name));
}

/// <summary>Collects the points of the metrics it is given, in memory. The metric objects are reused, so everything is copied in <see cref="Export"/>.</summary>
internal sealed class CollectingMetricExporter : BaseExporter<Metric>
{
    private readonly ConcurrentQueue<CollectedPoint> _points = new();

    public IReadOnlyList<CollectedPoint> Points => [.. _points];

    public override ExportResult Export(in Batch<Metric> batch)
    {
        foreach (var metric in batch)
        {
            foreach (var point in metric.GetMetricPoints())
            {
                var tags = new Dictionary<string, object?>();
                foreach (var tag in point.Tags)
                {
                    tags[tag.Key] = tag.Value;
                }

                _points.Enqueue(new CollectedPoint(metric.Name, point.GetSumLong(), tags));
            }
        }

        return ExportResult.Success;
    }
}

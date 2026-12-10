// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Diagnostics.Metrics;

using QDay.Core.Diagnostics;
using QDay.Core.Model;

namespace QDay.Core.Tests;

[Collection(ScanEngineSerial.Name)]
public sealed class ScanEngineDiagnosticsTests
{
    private sealed record Measurement(string Instrument, long Value, IReadOnlyDictionary<string, object?> Tags);

    private static MeterListener ListenToMeter(List<Measurement> measurements)
    {
        var listener = new MeterListener
        {
            InstrumentPublished = (instrument, l) =>
            {
                if (instrument.Meter.Name == QDayDiagnostics.MeterName)
                {
                    l.EnableMeasurementEvents(instrument);
                }
            },
        };
        listener.SetMeasurementEventCallback<long>((instrument, value, tags, _) =>
        {
            var copy = new Dictionary<string, object?>();
            foreach (var tag in tags)
            {
                copy[tag.Key] = tag.Value;
            }

            lock (measurements)
            {
                measurements.Add(new Measurement(instrument.Name, value, copy));
            }
        });
        listener.Start();
        return listener;
    }

    private static ActivityListener ListenToActivities(List<Activity> activities)
    {
        var listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == QDayDiagnostics.ActivitySourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllData,
            ActivityStopped = activity =>
            {
                lock (activities)
                {
                    activities.Add(activity);
                }
            },
        };
        ActivitySource.AddActivityListener(listener);
        return listener;
    }

    [Fact]
    public async Task Run_emits_the_three_activities_with_their_tags()
    {
        var activities = new List<Activity>();
        using var listener = ListenToActivities(activities);
        var provider = new FakeProvider(
            "diag-provider",
            [
                Fakes.Analyzer("diag.ok", "vault", (c, _) => Fakes.Examine(c)),
                Fakes.Analyzer("diag.bad", "vault", (_, _) => throw new InvalidOperationException()),
            ],
            [Fakes.Scope("diag-provider", "vault", "v1")]);

        await Fakes.Run(provider);

        var scan = Assert.Single(activities, a => a.OperationName == "qday.scan");
        Assert.Null(scan.Parent);

        var resolve = Assert.Single(activities, a => a.OperationName == "qday.resolve_scopes");
        Assert.Equal("diag-provider", resolve.GetTagItem("qday.provider"));
        Assert.Equal(scan.Id, resolve.ParentId);

        var analyze = activities.Where(a => a.OperationName == "qday.analyze").OrderBy(a => (string?)a.GetTagItem("qday.analyzer"), StringComparer.Ordinal).ToList();
        Assert.Equal(2, analyze.Count);
        Assert.All(analyze, a =>
        {
            Assert.Equal(scan.Id, a.ParentId);
            Assert.Equal("diag-provider", a.GetTagItem("qday.provider"));
            Assert.Equal("vault", a.GetTagItem("qday.scope.kind"));
            Assert.Equal("v1", a.GetTagItem("qday.scope.id"));
        });
        Assert.Equal("diag.bad", analyze[0].GetTagItem("qday.analyzer"));
        Assert.Equal(ActivityStatusCode.Error, analyze[0].Status);
        Assert.Equal("diag.ok", analyze[1].GetTagItem("qday.analyzer"));
        Assert.NotEqual(ActivityStatusCode.Error, analyze[1].Status);
    }

    [Fact]
    public async Task Run_counts_assets_findings_and_skipped_resources()
    {
        var measurements = new List<Measurement>();
        using var listener = ListenToMeter(measurements);
        var provider = Fakes.Provider("diag-counters", (c, _) =>
        {
            c.ResourceExamined();
            c.Report(Fakes.Asset("one"));
            c.Report(Fakes.Asset("two"));
            c.Report(Fakes.Skipped("diag-counters", "r1", SkipReason.Forbidden));
            return Task.CompletedTask;
        });

        var result = await Fakes.Run(provider);

        var assets = measurements.Where(m => m.Instrument == "qday.assets").ToList();
        Assert.Equal(2, assets.Sum(m => m.Value));
        Assert.All(assets, m =>
        {
            Assert.Equal("diag-counters", m.Tags["qday.provider"]);
            Assert.Equal("Key", m.Tags["qday.asset.kind"]);
        });

        var findings = measurements.Where(m => m.Instrument == "qday.findings").ToList();
        Assert.Equal(2, findings.Sum(m => m.Value));
        Assert.All(findings, m => Assert.Equal(result.Findings[0].Priority.ToString(), m.Tags["qday.priority"]));

        var skipped = Assert.Single(measurements, m => m.Instrument == "qday.resources.skipped");
        Assert.Equal(1, skipped.Value);
        Assert.Equal("diag-counters", skipped.Tags["qday.provider"]);
        Assert.Equal("Forbidden", skipped.Tags["qday.skip.reason"]);
    }

    [Fact]
    public void Throttled_and_forbidden_requests_are_counted_per_provider()
    {
        var measurements = new List<Measurement>();
        using var listener = ListenToMeter(measurements);

        QDayDiagnostics.RecordThrottledRequest("diag-http");
        QDayDiagnostics.RecordForbiddenRequest("diag-http");
        QDayDiagnostics.RecordForbiddenRequest("diag-http");

        var throttled = Assert.Single(measurements, m => m.Instrument == "qday.requests.throttled");
        Assert.Equal(1, throttled.Value);
        Assert.Equal("diag-http", throttled.Tags["qday.provider"]);
        var forbidden = measurements.Where(m => m.Instrument == "qday.requests.forbidden").ToList();
        Assert.Equal(2, forbidden.Sum(m => m.Value));
        Assert.All(forbidden, m => Assert.Equal("diag-http", m.Tags["qday.provider"]));
    }

    [Fact]
    public void Diagnostic_names_are_fixed()
    {
        Assert.Equal("QDay", QDayDiagnostics.ActivitySourceName);
        Assert.Equal("QDay", QDayDiagnostics.MeterName);
    }
}

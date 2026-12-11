// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Diagnostics.Metrics;

using Microsoft.Extensions.DependencyInjection;

using OpenTelemetry;
using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;

using QDay.Core.Diagnostics;

namespace QDay.OpenTelemetry.Tests;

public sealed class QDayInstrumentationTests
{
    // One scan of the fake provider (one scope, one analyzer) produces exactly these activities: the scan, the resolution of
    // the provider's scopes and the analysis of the one (scope, analyzer) pair.
    private static readonly string[] ExpectedActivities = ["qday.analyze", "qday.resolve_scopes", "qday.scan"];

    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Tracing_through_the_host_builder_collects_the_three_activities_of_a_scan()
    {
        const string provider = "otel-tests-trace-host";
        var processor = new CollectingProcessor();
        var services = new ServiceCollection();
        services.AddOpenTelemetry().WithTracing(tracing => tracing.AddQDayInstrumentation().AddProcessor(processor));
        await using var serviceProvider = services.BuildServiceProvider();
        _ = serviceProvider.GetRequiredService<TracerProvider>();

        var traceId = await Scans.RunAsync(provider, assetCount: 2, Token);

        Assert.Equal(ExpectedActivities, processor.NamesInTrace(traceId));
        Assert.All(processor.Activities.Where(a => a.TraceId == traceId), a => Assert.Equal(QDayDiagnostics.ActivitySourceName, a.SourceName));
    }

    [Fact]
    public async Task Tracing_without_the_extension_collects_no_activity_of_a_scan()
    {
        const string provider = "otel-tests-trace-control";
        const string controlSource = "QDay.OpenTelemetry.Tests.Control";
        var processor = new CollectingProcessor();
        using var controlActivities = new ActivitySource(controlSource);
        using var tracerProvider = Sdk.CreateTracerProviderBuilder().AddSource(controlSource).AddProcessor(processor).Build();

        var traceId = await Scans.RunAsync(provider, assetCount: 2, Token);
        // Proof that the provider and the processor work: an activity of another source, in the same trace, is collected.
        var root = new Activity("qday.tests.control-root") { ActivityTraceFlags = ActivityTraceFlags.Recorded };
        root.SetIdFormat(ActivityIdFormat.W3C);
        root.Start();
        using (controlActivities.StartActivity("control"))
        {
        }

        root.Stop();
        root.Dispose();

        Assert.Empty(processor.NamesInTrace(traceId));
        Assert.Contains(processor.Activities, a => a.SourceName == controlSource && a.Name == "control");
        Assert.DoesNotContain(processor.Activities, a => a.SourceName == QDayDiagnostics.ActivitySourceName);
    }

    [Fact]
    public async Task Metrics_through_the_host_builder_collect_the_assets_of_a_scan()
    {
        const string provider = "otel-tests-metrics-host";
        const int assets = 3;
        var exporter = new CollectingMetricExporter();
        var services = new ServiceCollection();
        services.AddOpenTelemetry().WithMetrics(metrics => metrics.AddQDayInstrumentation().AddReader(new BaseExportingMetricReader(exporter)));
        await using var serviceProvider = services.BuildServiceProvider();
        var meterProvider = serviceProvider.GetRequiredService<MeterProvider>();

        await Scans.RunAsync(provider, assets, Token);
        Assert.True(meterProvider.ForceFlush());

        var points = exporter.Points.Where(p => p.Instrument == "qday.assets" && Equals(p.Tags.GetValueOrDefault("qday.provider"), provider)).ToList();
        // Two kinds of asset, so two points; together they hold every asset of the scan.
        Assert.Equal(2, points.Count);
        Assert.Equal(assets, points.Sum(p => p.Sum));
    }

    [Fact]
    public async Task Metrics_without_the_extension_collect_no_instrument_of_qday()
    {
        const string provider = "otel-tests-metrics-control";
        const string controlMeter = "QDay.OpenTelemetry.Tests.Control";
        var exporter = new CollectingMetricExporter();
        using var meter = new Meter(controlMeter);
        var counter = meter.CreateCounter<long>("control.counter");
        using var meterProvider = Sdk.CreateMeterProviderBuilder().AddMeter(controlMeter).AddReader(new BaseExportingMetricReader(exporter)).Build();

        await Scans.RunAsync(provider, assetCount: 2, Token);
        // Proof that the provider and the exporter work: an instrument of another meter is collected.
        counter.Add(5);
        Assert.True(meterProvider.ForceFlush());

        Assert.Equal(5, Assert.Single(exporter.Points, p => p.Instrument == "control.counter").Sum);
        Assert.DoesNotContain(exporter.Points, p => p.Instrument.StartsWith("qday.", StringComparison.Ordinal));
    }

    [Fact]
    public void Tracing_method_refuses_a_null_builder()
    {
        var exception = Assert.Throws<ArgumentNullException>(() => QDayInstrumentationExtensions.AddQDayInstrumentation((TracerProviderBuilder)null!));

        Assert.Equal("builder", exception.ParamName);
    }

    [Fact]
    public void Metrics_method_refuses_a_null_builder()
    {
        var exception = Assert.Throws<ArgumentNullException>(() => QDayInstrumentationExtensions.AddQDayInstrumentation((MeterProviderBuilder)null!));

        Assert.Equal("builder", exception.ParamName);
    }

    [Fact]
    public void Tracing_method_returns_the_builder_it_was_given()
    {
        var builder = Sdk.CreateTracerProviderBuilder();

        Assert.Same(builder, builder.AddQDayInstrumentation());
    }

    [Fact]
    public void Metrics_method_returns_the_builder_it_was_given()
    {
        var builder = Sdk.CreateMeterProviderBuilder();

        Assert.Same(builder, builder.AddQDayInstrumentation());
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;

using QDay.Core.Diagnostics;

namespace QDay.OpenTelemetry.Tests;

/// <summary>
/// What each method asks of its builder, seen by a builder of the tests' own: exactly one name, QDay's, and the method hands back what the
/// builder's own method returned. A real provider cannot show either: it also accepts a wildcard, and its builder returns itself.
/// </summary>
public sealed class BuilderContractTests
{
    [Fact]
    public void Tracing_method_adds_exactly_the_source_of_qday_and_returns_what_the_builder_returned()
    {
        var builder = new RecordingTracerBuilder();

        var returned = builder.AddQDayInstrumentation();

        Assert.Equal([QDayDiagnostics.ActivitySourceName], builder.Sources);
        Assert.NotNull(builder.Returned);
        Assert.Same(builder.Returned, returned);
    }

    [Fact]
    public void Metrics_method_adds_exactly_the_meter_of_qday_and_returns_what_the_builder_returned()
    {
        var builder = new RecordingMeterBuilder();

        var returned = builder.AddQDayInstrumentation();

        Assert.Equal([QDayDiagnostics.MeterName], builder.Meters);
        Assert.NotNull(builder.Returned);
        Assert.Same(builder.Returned, returned);
    }

    private sealed class RecordingTracerBuilder : TracerProviderBuilder
    {
        public List<string> Sources { get; } = [];

        public TracerProviderBuilder? Returned { get; private set; }

        public override TracerProviderBuilder AddInstrumentation<TInstrumentation>(Func<TInstrumentation> instrumentationFactory) => this;

        public override TracerProviderBuilder AddLegacySource(string operationName) => this;

        // Returns another builder than itself, so that a method that hands back its own argument is told apart from one that hands back this result.
        public override TracerProviderBuilder AddSource(params string[] names)
        {
            Sources.AddRange(names);
            Returned = new RecordingTracerBuilder();
            return Returned;
        }
    }

    private sealed class RecordingMeterBuilder : MeterProviderBuilder
    {
        public List<string> Meters { get; } = [];

        public MeterProviderBuilder? Returned { get; private set; }

        public override MeterProviderBuilder AddInstrumentation<TInstrumentation>(Func<TInstrumentation> instrumentationFactory) => this;

        public override MeterProviderBuilder AddMeter(params string[] names)
        {
            Meters.AddRange(names);
            Returned = new RecordingMeterBuilder();
            return Returned;
        }
    }
}

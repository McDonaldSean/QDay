// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;

using QDay.Core.Diagnostics;

namespace QDay.OpenTelemetry;

/// <summary>
/// Adds QDay's telemetry to an OpenTelemetry provider. QDay's libraries write their activities and counters with the types of
/// <c>System.Diagnostics</c> and reference no OpenTelemetry package; this package is the optional link between the two.
/// </summary>
/// <example>
/// <code>
/// services.AddOpenTelemetry()
///     .WithTracing(tracing => tracing.AddQDayInstrumentation())
///     .WithMetrics(metrics => metrics.AddQDayInstrumentation());
/// </code>
/// </example>
public static class QDayInstrumentationExtensions
{
    /// <summary>Subscribes the tracer provider to the activity source that QDay's scan engine writes to, <see cref="QDayDiagnostics.ActivitySourceName"/>.</summary>
    /// <param name="builder">The tracer provider builder to add the source to.</param>
    /// <returns>The builder, as returned by its own <c>AddSource</c> method, so that calls can be chained.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="builder"/> is <see langword="null"/>.</exception>
    /// <remarks>
    /// This adds QDay's own source only. The sources of other libraries that a scan uses, for example of an HTTP pipeline,
    /// are added separately.
    /// </remarks>
    public static TracerProviderBuilder AddQDayInstrumentation(this TracerProviderBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        return builder.AddSource(QDayDiagnostics.ActivitySourceName);
    }

    /// <summary>Subscribes the meter provider to the meter that QDay's scan engine writes its counters to, <see cref="QDayDiagnostics.MeterName"/>.</summary>
    /// <param name="builder">The meter provider builder to add the meter to.</param>
    /// <returns>The builder, as returned by its own <c>AddMeter</c> method, so that calls can be chained.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="builder"/> is <see langword="null"/>.</exception>
    /// <remarks>
    /// This adds QDay's own meter only. The meters of other libraries that a scan uses, for example of an HTTP pipeline,
    /// are added separately.
    /// </remarks>
    public static MeterProviderBuilder AddQDayInstrumentation(this MeterProviderBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        return builder.AddMeter(QDayDiagnostics.MeterName);
    }
}

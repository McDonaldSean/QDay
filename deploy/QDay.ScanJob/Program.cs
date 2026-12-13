// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

// Runs one QDay scan, writes the reports to blob storage and exits. The scan only reads; the job writes only to its own storage.
//
//   az login
//   dotnet run --project deploy/QDay.ScanJob          (settings: deploy/README.md)

using Azure.Core;
using Azure.Identity;

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

using OpenTelemetry;

using QDay.Azure.DependencyInjection;
using QDay.Core.DependencyInjection;
using QDay.OpenTelemetry;
using QDay.ScanJob;

var builder = Host.CreateApplicationBuilder(args);

// Traces, metrics and logs go to an OTLP endpoint (the Aspire dashboard) only when the host of the job sets one.
var telemetry = builder.Services.AddOpenTelemetry()
    .WithTracing(tracing => tracing.AddQDayInstrumentation())
    .WithMetrics(metrics => metrics.AddQDayInstrumentation())
    .WithLogging();
if (!string.IsNullOrWhiteSpace(builder.Configuration["OTEL_EXPORTER_OTLP_ENDPOINT"]))
{
    telemetry.UseOtlpExporter();
}

builder.Services.AddSingleton(services => ScanJobSettings.Read(services.GetRequiredService<IConfiguration>()));

// Development signs in as the developer. Anywhere else the job signs in with the managed identity of the Azure resource
// it runs in.
builder.Services.AddSingleton<TokenCredential>(services => builder.Environment.IsDevelopment()
    ? new DefaultAzureCredential()
    : new ManagedIdentityCredential(services.GetRequiredService<ScanJobSettings>().ManagedIdentity));
builder.Services.AddQDay().AddAzure((services, options) =>
    services.GetRequiredService<ScanJobSettings>().Apply(options, services.GetRequiredService<TokenCredential>()));

using var host = builder.Build();
await host.StartAsync();

var exitCode = await ScanJobRunner.RunAsync(host.Services, host.Services.GetRequiredService<IHostApplicationLifetime>().ApplicationStopping);

// Stopping and disposing the host sends what the telemetry providers still hold before the process exits.
await host.StopAsync();
return exitCode;

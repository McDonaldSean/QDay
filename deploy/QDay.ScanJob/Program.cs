// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

// Runs one QDay scan, writes the reports to blob storage and exits. The scan only reads; the job writes only to its own storage.
//
//   az login
//   dotnet run --project deploy/QDay.ScanJob          (settings: deploy/README.md)

using Azure.Core;
using Azure.Identity;

using Microsoft.Extensions.Azure;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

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

// The settings are read by hand (no reflection) and checked when the host starts, so that every problem is reported at once.
builder.Services.AddOptions<ScanJobOptions>().Configure<IConfiguration>(ScanJobOptions.Bind).ValidateOnStart();
builder.Services.AddSingleton<IValidateOptions<ScanJobOptions>, ScanJobOptionsValidator>();
builder.Services.AddSingleton(services => ScanJobSettings.From(services.GetRequiredService<IOptions<ScanJobOptions>>().Value));

// Development signs in as the developer. Anywhere else the job signs in with the managed identity of the Azure resource
// it runs in.
builder.Services.AddSingleton<TokenCredential>(services => builder.Environment.IsDevelopment()
    ? new DefaultAzureCredential()
    : new ManagedIdentityCredential(services.GetRequiredService<ScanJobSettings>().ManagedIdentity));

// The reports go to the storage of ConnectionStrings__blobs, signed in with the same credential as the scan.
builder.AddAzureBlobServiceClient(ScanJobOptions.StorageConnectionName,
    configureClientBuilder: blobs => blobs.WithCredential(services => services.GetRequiredService<TokenCredential>()));

// The scan reads the targets of the settings in their cloud, signed in with the credential above. No target means every
// subscription the credential can see.
builder.Services.AddQDay().AddAzure((services, azure) =>
{
    var settings = services.GetRequiredService<ScanJobSettings>();
    azure.Credential = services.GetRequiredService<TokenCredential>();
    azure.ArmEnvironment = settings.ArmEnvironment;
    foreach (var target in settings.Targets)
    {
        azure.Targets.Add(target);
    }
});

using var host = builder.Build();
try
{
    await host.StartAsync();
}
catch (OptionsValidationException)
{
    // The host has logged every problem ("Hosting failed to start"), naming the setting and never its value.
    return ExitCodes.Failed;
}

var exitCode = await ScanJobRunner.RunAsync(host.Services, host.Services.GetRequiredService<IHostApplicationLifetime>().ApplicationStopping);

// Stopping and disposing the host sends what the telemetry providers still hold before the process exits.
await host.StopAsync();
return exitCode;

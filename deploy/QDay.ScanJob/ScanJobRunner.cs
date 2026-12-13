// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using Azure.Core;

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

using QDay.Core.Model;
using QDay.Core.Scanning;
using QDay.Reporting;

namespace QDay.ScanJob;

/// <summary>Runs one scan and writes its reports to blob storage.</summary>
internal static class ScanJobRunner
{
    /// <summary>Runs the job. Settings that are not valid, when they are first asked for here, end it with exit code 3 like any other failure.</summary>
    /// <param name="services">The services of the host.</param>
    /// <param name="cancellationToken">Stops the job.</param>
    /// <returns>The exit code.</returns>
    public static async Task<int> RunAsync(IServiceProvider services, CancellationToken cancellationToken)
    {
        var logger = services.GetRequiredService<ILoggerFactory>().CreateLogger("QDay.ScanJob");
        try
        {
            var settings = services.GetRequiredService<ScanJobSettings>();
            var credential = services.GetRequiredService<TokenCredential>();

            // The one thing the job writes besides the reports: the container of its own storage. The scan itself only reads.
            var container = ReportBlobs.CreateServiceClient(settings.Storage, credential).GetBlobContainerClient(settings.ContainerName);
            await container.CreateIfNotExistsAsync(cancellationToken: cancellationToken).ConfigureAwait(false);

            var result = await services.GetRequiredService<ScanEngine>().RunAsync(cancellationToken: cancellationToken).ConfigureAwait(false);

            var report = new ScanReport(result, ThisAssembly.AssemblyInformationalVersion);
            var uris = await ReportBlobs.UploadAsync(container, report, settings.Reports, cancellationToken).ConfigureAwait(false);

            LogSummary(logger, result, uris);
            return ExitCodes.For(result);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            ScanJobLog.Cancelled(logger);
            return ExitCodes.Cancelled;
        }
        catch (Exception ex)
        {
            ScanJobLog.Failed(logger, ex.GetType().Name, ex.Message);
            return ExitCodes.Failed;
        }
    }

    private static void LogSummary(ILogger logger, ScanResult result, IReadOnlyList<Uri> reports)
    {
        var byPriority = string.Join(", ", Enum.GetValues<FindingPriority>().Reverse().Select(priority => $"{priority.ToString().ToLowerInvariant()} {result.Findings.Count(f => f.Priority == priority)}"));
        ScanJobLog.Summary(logger, result.Status, result.Assets.Count, result.Findings.Count, byPriority);
        foreach (var report in reports)
        {
            ScanJobLog.ReportWritten(logger, report);
        }
    }
}

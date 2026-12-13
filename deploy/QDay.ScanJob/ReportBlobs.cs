// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Globalization;

using Azure;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;

using QDay.Reporting;

namespace QDay.ScanJob;

/// <summary>Where the reports of a scan go in the blob container, and how they get there.</summary>
internal static class ReportBlobs
{
    /// <summary>The name of the blob of a report: a folder named for the start of the scan (UTC), then the default file name of the writer.</summary>
    /// <param name="startedAt">When the scan started.</param>
    /// <param name="writer">The writer of the report.</param>
    /// <returns>The blob name, for example <c>2026-01-31T060000Z/qday-report.sarif</c>.</returns>
    public static string BlobName(DateTimeOffset startedAt, ReportWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);

        return $"{startedAt.UtcDateTime.ToString("yyyy-MM-dd'T'HHmmss'Z'", CultureInfo.InvariantCulture)}/{writer.DefaultFileName}";
    }

    /// <summary>The content type of a report.</summary>
    /// <param name="writer">The writer of the report.</param>
    /// <returns>The media type, with the character set for text.</returns>
    public static string ContentType(ReportWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);

        return writer.Format switch
        {
            "cbom" => "application/vnd.cyclonedx+json; charset=utf-8",
            "sarif" => "application/sarif+json; charset=utf-8",
            "md" => "text/markdown; charset=utf-8",
            "html" => "text/html; charset=utf-8",
            "csv" => "text/csv; charset=utf-8",
            _ => "application/octet-stream",
        };
    }

    /// <summary>
    /// Writes each report to its own blob. Each report is written whole to memory first, so that no partial report is ever uploaded, and a blob is only created, never replaced.
    /// </summary>
    /// <param name="container">The container.</param>
    /// <param name="report">The report.</param>
    /// <param name="writers">The writers.</param>
    /// <param name="cancellationToken">Cancels the upload.</param>
    /// <returns>The URIs of the blobs, without any credential.</returns>
    public static async Task<IReadOnlyList<Uri>> UploadAsync(BlobContainerClient container, ScanReport report, IReadOnlyList<ReportWriter> writers, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(container);
        ArgumentNullException.ThrowIfNull(report);
        ArgumentNullException.ThrowIfNull(writers);

        var uris = new List<Uri>();
        foreach (var writer in writers)
        {
            using var content = new MemoryStream();
            await writer.WriteAsync(report, content, cancellationToken).ConfigureAwait(false);
            content.Position = 0;

            var blob = container.GetBlobClient(BlobName(report.Result.StartedAt, writer));
            var options = new BlobUploadOptions
            {
                HttpHeaders = new BlobHttpHeaders { ContentType = ContentType(writer) },
                Conditions = new BlobRequestConditions { IfNoneMatch = ETag.All },
            };
            await blob.UploadAsync(content, options, cancellationToken).ConfigureAwait(false);
            uris.Add(blob.Uri);
        }

        return uris;
    }
}

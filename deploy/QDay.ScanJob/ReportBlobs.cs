// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Globalization;

using Azure;
using Azure.Core;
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

    /// <summary>Tells whether a storage connection value is the URI of a blob service, as Azure gives it, and not a connection string, as the Azurite emulator gives it.</summary>
    /// <param name="value">The value of <c>ConnectionStrings__blobs</c>.</param>
    /// <param name="serviceUri">The URI, when the value is one.</param>
    /// <returns><see langword="true"/> when the value is an absolute http or https URI.</returns>
    public static bool TryGetServiceUri(string value, out Uri? serviceUri)
    {
        ArgumentNullException.ThrowIfNull(value);

        if (Uri.TryCreate(value.Trim(), UriKind.Absolute, out var uri) && uri.Scheme is "https" or "http")
        {
            serviceUri = uri;
            return true;
        }

        serviceUri = null;
        return false;
    }

    /// <summary>Creates the client of the blob service: a URI is used with the credential of the job, anything else is taken as a connection string.</summary>
    /// <param name="connection">The value of the connection.</param>
    /// <param name="credential">The credential for a URI.</param>
    /// <returns>The client.</returns>
    /// <exception cref="InvalidOperationException">The connection string is not valid.</exception>
    public static BlobServiceClient CreateServiceClient(string connection, TokenCredential credential)
    {
        if (TryGetServiceUri(connection, out var uri))
        {
            return new BlobServiceClient(uri, credential);
        }

        try
        {
            return new BlobServiceClient(connection);
        }
        catch (ArgumentException)
        {
            // The message of the library could repeat the connection string, which holds a key.
            throw new InvalidOperationException("The storage connection is neither a blob service URI nor a valid connection string.");
        }
        catch (FormatException)
        {
            throw new InvalidOperationException("The storage connection is neither a blob service URI nor a valid connection string.");
        }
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

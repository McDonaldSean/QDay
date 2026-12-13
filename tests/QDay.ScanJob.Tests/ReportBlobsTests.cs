// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using QDay.Reporting;

namespace QDay.ScanJob.Tests;

public class ReportBlobsTests
{
    // 2026-01-31 06:00:05 at +02:00 is 04:00:05 UTC.
    private static readonly DateTimeOffset Started = new(2026, 1, 31, 6, 0, 5, TimeSpan.FromHours(2));

    [Theory]
    [InlineData("cbom", "2026-01-31T040005Z/qday-report.cdx.json")]
    [InlineData("sarif", "2026-01-31T040005Z/qday-report.sarif")]
    [InlineData("md", "2026-01-31T040005Z/qday-report.md")]
    [InlineData("html", "2026-01-31T040005Z/qday-report.html")]
    [InlineData("csv", "2026-01-31T040005Z/qday-report.csv")]
    public void A_report_goes_to_a_folder_named_for_the_start_of_the_scan_in_utc(string format, string expected)
    {
        Assert.Equal(expected, ReportBlobs.BlobName(Started, ReportWriters.Find(format)!));
    }

    [Fact]
    public void Every_report_writer_has_a_content_type_of_its_own()
    {
        var types = ReportWriters.All.Select(ReportBlobs.ContentType).ToList();

        Assert.Equal(types.Count, types.Distinct(StringComparer.Ordinal).Count());
        Assert.DoesNotContain("application/octet-stream", types);
    }

    [Theory]
    [InlineData("cbom", "application/vnd.cyclonedx+json; charset=utf-8")]
    [InlineData("sarif", "application/sarif+json; charset=utf-8")]
    [InlineData("html", "text/html; charset=utf-8")]
    public void The_content_type_names_the_format(string format, string expected)
    {
        Assert.Equal(expected, ReportBlobs.ContentType(ReportWriters.Find(format)!));
    }
}

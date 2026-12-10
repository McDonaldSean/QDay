// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Reporting.Tests;

public class SarifWriterContractTests : JsonWriterContractTests
{
    protected override ReportWriter CreateWriter() => new SarifReportWriter();

    [Fact]
    public void The_writer_names_its_format_and_its_file()
    {
        var writer = new SarifReportWriter();

        Assert.Equal("sarif", writer.Format);
        Assert.Equal("qday-report.sarif", writer.DefaultFileName);
        Assert.Same(ReportWriters.All[1], ReportWriters.Find("SARIF"));
        Assert.IsType<SarifReportWriter>(ReportWriters.All[1]);
    }
}

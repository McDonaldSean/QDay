// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Reporting.Tests;

public class CycloneDxWriterContractTests : JsonWriterContractTests
{
    // The fixed serial number makes two writes comparable, as the tests of the culture need; the serial number has its own tests.
    protected override ReportWriter CreateWriter() => CycloneDxTestSupport.Writer();

    [Fact]
    public void The_writer_names_its_format_and_its_file()
    {
        var writer = new CycloneDxReportWriter();

        Assert.Equal("cbom", writer.Format);
        Assert.Equal("qday-report.cdx.json", writer.DefaultFileName);
    }

    [Fact]
    public void The_writer_is_the_first_of_all_and_is_found_by_its_format_in_any_case()
    {
        Assert.IsType<CycloneDxReportWriter>(ReportWriters.All[0]);
        Assert.Same(ReportWriters.All[0], ReportWriters.Find("cbom"));
        Assert.Same(ReportWriters.All[0], ReportWriters.Find("CBOM"));
    }

    [Fact]
    public void A_null_source_of_serial_numbers_is_refused()
    {
        Assert.Equal("serial", Assert.Throws<ArgumentNullException>(() => new CycloneDxReportWriter(null!)).ParamName);
    }
}

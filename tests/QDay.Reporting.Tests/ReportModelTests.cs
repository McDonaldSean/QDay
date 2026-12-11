// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using static QDay.Reporting.Tests.CsvTestSupport;

namespace QDay.Reporting.Tests;

public class ReportModelTests
{
    [Fact]
    public void Constructor_keeps_its_values_and_defaults_the_tool_name()
    {
        var result = Result();
        var report = new ScanReport(result, "1.2.3");

        Assert.Same(result, report.Result);
        Assert.Equal("1.2.3", report.ToolVersion);
        Assert.Equal("QDay", report.ToolName);
        Assert.Equal("Other", new ScanReport(result, "1", "Other").ToolName);
    }

    [Fact]
    public void Constructor_rejects_a_null_result()
    {
        Assert.Throws<ArgumentNullException>(() => new ScanReport(null!, "1"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("  ")]
    public void Constructor_rejects_a_blank_version_or_name(string? value)
    {
        Assert.ThrowsAny<ArgumentException>(() => new ScanReport(Result(), value!));
        Assert.ThrowsAny<ArgumentException>(() => new ScanReport(Result(), "1", value!));
    }

    [Fact]
    public void FindAsset_hit_miss_and_ordinal_case()
    {
        var asset = Asset("Abc");
        var report = Report(Result(assets: [asset]));

        Assert.Same(asset, report.FindAsset("Abc"));
        Assert.Null(report.FindAsset("abc"));
        Assert.Null(report.FindAsset("missing"));
        Assert.Null(report.FindAsset(""));
    }

    [Fact]
    public void FindAsset_returns_the_first_of_two_assets_with_the_same_id()
    {
        var first = Asset("dup", "first");
        var second = Asset("dup", "second");

        Assert.Same(first, Report(Result(assets: [first, second])).FindAsset("dup"));
    }

    [Fact]
    public void FindAsset_returns_null_for_a_null_id_whether_or_not_the_result_has_assets()
    {
        Assert.Null(Report(Result()).FindAsset(null));
        Assert.Null(Report(Result(assets: [Asset("a")])).FindAsset(null));
    }

    [Fact]
    public void An_asset_without_an_id_does_not_stop_the_report_and_cannot_be_looked_up()
    {
        var withoutId = Asset("a") with { Id = null! };
        var other = Asset("b");

        var report = Report(Result(assets: [withoutId, other]));

        Assert.Null(report.FindAsset("a"));
        Assert.Same(other, report.FindAsset("b"));
    }

    [Theory]
    [InlineData("csv")]
    [InlineData("CSV")]
    [InlineData("Csv")]
    public void Find_returns_the_csv_writer_ignoring_case(string format)
    {
        Assert.IsType<CsvReportWriter>(ReportWriters.Find(format));
    }

    [Theory]
    [InlineData("json")]
    [InlineData("csv ")]
    [InlineData("")]
    [InlineData(null)]
    public void Find_returns_null_for_unknown_null_or_empty(string? format)
    {
        Assert.Null(ReportWriters.Find(format));
    }

    [Fact]
    public void Find_ignores_case_under_the_turkish_culture()
    {
        using (Culture("tr-TR"))
        {
            Assert.NotNull(ReportWriters.Find("CSV"));
        }
    }

    [Fact]
    public void All_holds_exactly_one_writer_of_each_format()
    {
        Assert.NotEmpty(ReportWriters.All);
        Assert.Equal(ReportWriters.All.Count, ReportWriters.All.Select(w => w.Format).Distinct(StringComparer.Ordinal).Count());
        Assert.Single(ReportWriters.All, w => w is CsvReportWriter);
        Assert.Single(ReportWriters.All, w => w is MarkdownReportWriter);
        Assert.Single(ReportWriters.All, w => w is HtmlReportWriter);
        Assert.Single(ReportWriters.All, w => w is SarifReportWriter);
        Assert.Single(ReportWriters.All, w => w is CycloneDxReportWriter);
        Assert.All(ReportWriters.All, w => Assert.Same(w, ReportWriters.Find(w.Format)));
    }
}

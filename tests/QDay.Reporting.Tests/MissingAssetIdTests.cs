// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using static QDay.Reporting.Tests.CsvTestSupport;
using static QDay.Reporting.Tests.MarkdownTestSupport;

namespace QDay.Reporting.Tests;

public class MissingAssetIdTests
{
    // The fields that a finding takes from its asset: name, kind, and everything from the provider to the certificate details.
    private static readonly int[] AssetFields = [5, 6, .. Enumerable.Range(12, 13)];

    // The model says a finding always has an asset ID, but a careless deserializer can leave it null.
    private static ScanReport ReportWithNullAssetId() =>
        Report(Result([Asset("a")], [Finding("x") with { AssetId = null! }, Finding("ghost")]));

    [Fact]
    public void Looking_up_a_null_asset_id_gives_null()
    {
        Assert.Null(ReportWithNullAssetId().FindAsset(null));
    }

    [Fact]
    public async Task The_csv_row_of_a_finding_without_an_asset_id_is_the_row_of_a_missing_asset_with_an_empty_resource_id()
    {
        var rows = await WriteRowsAsync(ReportWithNullAssetId().Result);

        Assert.Equal(3, rows.Count);
        var row = rows[1];
        Assert.Equal(28, row.Length);
        Assert.Equal("finding", row[0]);
        Assert.Equal("QDAY1001/x", row[27]);
        foreach (var i in AssetFields)
        {
            Assert.True(row[i].Length == 0, "Field " + i + " is not empty: " + row[i]);
        }

        // The finding of a missing asset keeps the ID in the resource ID field; the others are empty in the same way.
        Assert.Equal("ghost", rows[2][14]);
        foreach (var i in AssetFields)
        {
            Assert.True(i == 14 || rows[2][i].Length == 0, "Field " + i + " is not empty: " + rows[2][i]);
        }
    }

    [Fact]
    public async Task The_markdown_rows_of_a_finding_without_an_asset_id_have_a_dash_for_the_asset_and_the_resource()
    {
        var text = await WriteTextAsync(ReportWithNullAssetId());

        Assert.Contains("| 1 | High | 80 | - | `RSA-2048` | - | - |\n", text, StringComparison.Ordinal);
        Assert.Contains("| 1 | High | 80 | `QDAY1001` | - | `RSA-2048` | Authentication | - | - |\n", text, StringComparison.Ordinal);
        Assert.Contains("### 1. -\n", text, StringComparison.Ordinal);
        Assert.Contains("- Resource: -\n", text, StringComparison.Ordinal);
        Assert.Contains("| 2 | High | 80 | - | `RSA-2048` | - | `ghost` |\n", text, StringComparison.Ordinal);
        Assert.Equal('\n', text[^1]);
        Assert.Contains("## How to read this report\n", text, StringComparison.Ordinal);
    }
}

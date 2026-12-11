// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Reporting;

/// <summary>The report writers that ship with QDay.</summary>
public static class ReportWriters
{
    private static readonly ReportWriter[] Writers = [new CycloneDxReportWriter(), new SarifReportWriter(), new MarkdownReportWriter(), new HtmlReportWriter(), new CsvReportWriter()];
    private static readonly IReadOnlyList<ReportWriter> ReadOnlyWriters = Array.AsReadOnly(Writers);

    /// <summary>Gets every report writer, in a fixed order.</summary>
    public static IReadOnlyList<ReportWriter> All => ReadOnlyWriters;

    /// <summary>Finds a writer by its format token, ignoring case.</summary>
    /// <param name="format">The format token, for example <c>csv</c>.</param>
    /// <returns>The writer, or <see langword="null"/> when the format is unknown, null or empty.</returns>
    public static ReportWriter? Find(string? format)
    {
        if (string.IsNullOrEmpty(format))
        {
            return null;
        }

        foreach (var writer in Writers)
        {
            if (string.Equals(writer.Format, format, StringComparison.OrdinalIgnoreCase))
            {
                return writer;
            }
        }

        return null;
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text;

using QDay.Core.Model;

namespace QDay.Reporting;

/// <summary>
/// Writes a report as CSV: one header row, then a row for each finding, each skipped resource and each unresolved target.
/// The file is UTF-8 without a byte order mark and every row ends with CR LF. The last three columns say which dated milestones apply to the asset of a
/// finding: the earliest one (its ID and its date as <c>yyyy-MM-dd</c>) and all of them, their IDs separated by <c>;</c>, earliest first.
/// </summary>
/// <remarks>
/// The file is meant to be opened in spreadsheet programs, which run a value that starts with <c>=</c>, <c>+</c>, <c>-</c>, <c>@</c>,
/// a tab or a carriage return as a formula. The values come from certificates and resource names that someone else may control. So
/// such a value is written with a single quote in front of it, and a program that parses the file must expect that quote. A value
/// that needs it is also quoted as RFC 4180 asks. An unpaired surrogate in a value is written as U+FFFD. No value is changed in any
/// other way, shortened or dropped. The file is data for programs, so unlike the Markdown report it keeps every character,
/// including those that are invisible by default.
/// </remarks>
public sealed class CsvReportWriter : ReportWriter
{
    private const int FieldCount = 31;

    private static readonly string[] Header =
    [
        "record", "priority", "score", "rule_id", "title", "asset_name", "asset_kind", "algorithm", "algorithm_role",
        "quantum_safety", "exposure", "remediability", "provider", "resource_type", "resource_id", "parent_resource_id",
        "account_id", "scope_id", "region", "subject", "issuer", "not_before", "not_after", "is_ca", "sha256_thumbprint",
        "reason", "error_code", "finding_id", "earliest_milestone_id", "earliest_milestone_date", "milestone_ids",
    ];

    /// <inheritdoc/>
    public override string Format => "csv";

    /// <inheritdoc/>
    public override string DefaultFileName => "qday-report.csv";

    /// <inheritdoc/>
    protected override async Task WriteCoreAsync(ScanReport report, Stream output, CancellationToken cancellationToken)
    {
        // The writer is never disposed (see ReportText.CreateWriter): the only flush is the one at the end, with the token.
        var writer = ReportText.CreateWriter(output);
        var fields = new string?[FieldCount];
        var row = new StringBuilder();
        await WriteRowAsync(writer, row, Header, cancellationToken).ConfigureAwait(false);

        foreach (var finding in report.Result.Findings)
        {
            cancellationToken.ThrowIfCancellationRequested();
            FillFinding(fields, finding, report.FindAsset(finding.AssetId));
            await WriteRowAsync(writer, row, fields, cancellationToken).ConfigureAwait(false);
        }

        foreach (var skipped in report.Result.Skipped)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Array.Clear(fields);
            fields[0] = "skipped";
            fields[12] = skipped.ProviderName;
            fields[13] = skipped.ResourceType;
            fields[14] = skipped.ResourceId;
            fields[25] = ReportText.EnumText(skipped.Reason);
            fields[26] = skipped.ErrorCode;
            await WriteRowAsync(writer, row, fields, cancellationToken).ConfigureAwait(false);
        }

        foreach (var target in report.Result.UnresolvedTargets)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Array.Clear(fields);
            fields[0] = "unresolved";
            fields[12] = target.ProviderName;
            fields[13] = target.Kind;
            fields[14] = target.Id;
            fields[25] = ReportText.EnumText(target.Reason);
            fields[26] = target.ErrorCode;
            await WriteRowAsync(writer, row, fields, cancellationToken).ConfigureAwait(false);
        }

        await writer.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    // Makes one value safe for a spreadsheet and for CSV. Values come from certificates and resource names that someone else may
    // control, and the file is opened in spreadsheet programs. Step 1 puts a single quote in front of a value that starts with a
    // character a spreadsheet runs as a formula (=, +, -, @, tab, CR), so that it shows as text and is not executed. Step 2 quotes
    // the value as RFC 4180 asks, so that a comma, quote or line break cannot split or end a field. The order matters: step 2 sees the
    // quote that step 1 added. A null value is an empty field. Nothing else is changed.
    internal static string Escape(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        if (value[0] is '=' or '+' or '-' or '@' or '\t' or '\r')
        {
            value = "'" + value;
        }

        var needsQuotes = value.AsSpan().IndexOfAny(",\"\r\n") >= 0 || value[0] == ' ' || value[^1] == ' ';
        return needsQuotes ? "\"" + value.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"" : value;
    }

    private static void FillFinding(string?[] fields, Finding finding, CryptoAsset? asset)
    {
        Array.Clear(fields);
        fields[0] = "finding";
        fields[1] = ReportText.EnumText(finding.Priority);
        fields[2] = finding.Score.ToString(CultureInfo.InvariantCulture);
        fields[3] = finding.RuleId;
        fields[4] = finding.Title;
        fields[7] = finding.Algorithm.Algorithm.Name;
        fields[8] = ReportText.EnumText(finding.Algorithm.Role);
        fields[9] = ReportText.EnumText(finding.Safety);
        fields[10] = ReportText.EnumText(finding.Exposure);
        fields[11] = ReportText.EnumText(finding.Remediability);
        fields[27] = finding.Id;

        if (asset is null)
        {
            fields[14] = finding.AssetId;
            return;
        }

        fields[5] = asset.Name;
        fields[6] = ReportText.EnumText(asset.Kind);
        fields[12] = asset.Location.ProviderId;
        fields[13] = asset.Location.ResourceType;
        fields[14] = asset.Location.ResourceId;
        fields[15] = asset.Location.ParentResourceId;
        fields[16] = asset.Location.AccountId;
        fields[17] = asset.Location.ScopeId;
        fields[18] = asset.Location.Region;

        var milestones = asset.Milestones;
        if (milestones.Count > 0)
        {
            fields[28] = milestones[0].Id;
            fields[29] = ReportText.MilestoneDay(milestones[0]);
            fields[30] = string.Join(';', milestones.Select(milestone => milestone.Id));
        }

        if (asset.Certificate is { } certificate)
        {
            fields[19] = certificate.Subject;
            fields[20] = certificate.Issuer;
            fields[21] = FormatDate(certificate.NotBefore);
            fields[22] = FormatDate(certificate.NotAfter);
            fields[23] = certificate.IsCertificateAuthority ? "true" : "false";
            fields[24] = certificate.Sha256Thumbprint;
        }
    }

    private static string FormatDate(DateTimeOffset value) =>
        value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    private static async Task WriteRowAsync(StreamWriter writer, StringBuilder row, string?[] fields, CancellationToken cancellationToken)
    {
        row.Clear();
        for (var i = 0; i < fields.Length; i++)
        {
            if (i > 0)
            {
                row.Append(',');
            }

            row.Append(Escape(fields[i]));
        }

        row.Append("\r\n");
        await writer.WriteAsync(row, cancellationToken).ConfigureAwait(false);
    }
}

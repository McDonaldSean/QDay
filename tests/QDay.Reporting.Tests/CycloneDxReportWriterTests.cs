// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

using QDay.Core.Model;

using static QDay.Reporting.Tests.CsvTestSupport;
using static QDay.Reporting.Tests.CycloneDxTestSupport;
using static QDay.Reporting.Tests.JsonTestSupport;

namespace QDay.Reporting.Tests;

/// <summary>The document as a whole: its text, the serial number, the timestamp, the composition and the metadata.</summary>
public partial class CycloneDxReportWriterTests
{
    [GeneratedRegex(@"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", RegexOptions.CultureInvariant)]
    private static partial Regex SerialPattern();

    [Fact]
    public async Task The_whole_document_of_the_fixed_report_is_written_as_expected()
    {
        var bytes = await BytesAsync(CycloneDxFixedDocument.Report());

        Assert.Equal(CycloneDxFixedDocument.Text + "\n", Text(bytes));
    }

    [Fact]
    public async Task The_top_level_properties_come_in_the_fixed_order()
    {
        using var document = await WriteAsync(CycloneDxFixedDocument.Report());

        Assert.Equal(
            ["$schema", "bomFormat", "specVersion", "serialNumber", "version", "metadata", "components", "dependencies", "compositions"],
            Names(document.RootElement));
        Assert.Equal(["timestamp", "lifecycles", "tools", "properties"], Names(document.RootElement.GetProperty("metadata")));
    }

    [Fact]
    public async Task The_injected_serial_number_is_written_with_the_prefix_and_in_lower_case()
    {
        var serial = new Guid("ABCDEF01-2345-4ABC-8DEF-0123456789AB");
        var writer = new CycloneDxReportWriter(() => serial);

        using var document = await WriteAndParseAsync(writer, FixedReport());

        Assert.Equal("urn:uuid:abcdef01-2345-4abc-8def-0123456789ab", document.RootElement.GetProperty("serialNumber").GetString());
    }

    [Fact]
    public async Task The_serial_number_does_not_depend_on_the_culture()
    {
        using (Culture("ar-SA"))
        {
            using var document = await WriteAsync(FixedReport());

            Assert.Equal(FixedSerialText, document.RootElement.GetProperty("serialNumber").GetString());
        }
    }

    [Fact]
    public async Task The_public_constructor_gives_every_write_a_new_serial_number_in_the_expected_form()
    {
        var writer = new CycloneDxReportWriter();
        var serials = new List<string>();
        for (var i = 0; i < 5; i++)
        {
            using var document = await WriteAndParseAsync(writer, FixedReport());
            serials.Add(document.RootElement.GetProperty("serialNumber").GetString()!);
        }

        Assert.All(serials, serial => Assert.Matches(SerialPattern(), serial));
        Assert.Equal(5, serials.Distinct(StringComparer.Ordinal).Count());
    }

    [Fact]
    public async Task The_serial_source_is_called_once_for_every_write()
    {
        var calls = 0;
        var writer = new CycloneDxReportWriter(() =>
        {
            calls++;
            return Guid.NewGuid();
        });

        await WriteBytesAsync(writer, FixedReport());
        Assert.Equal(1, calls);
        await WriteBytesAsync(writer, FixedReport());
        Assert.Equal(2, calls);
    }

    [Fact]
    public async Task Apart_from_the_serial_number_two_writes_of_the_same_report_give_the_same_bytes()
    {
        var report = CycloneDxFixedDocument.Report();
        var first = Text(await WriteBytesAsync(new CycloneDxReportWriter(), report));
        var second = Text(await WriteBytesAsync(new CycloneDxReportWriter(), report));

        Assert.NotEqual(first, second);
        var pattern = new Regex(@"""serialNumber"": ""[^""]*""", RegexOptions.CultureInvariant);
        Assert.Equal(pattern.Replace(first, string.Empty), pattern.Replace(second, string.Empty));
    }

    [Fact]
    public async Task The_timestamp_is_the_completion_of_the_scan_in_utc_also_for_a_value_with_another_offset()
    {
        var result = Result() with
        {
            StartedAt = new DateTimeOffset(2031, 1, 2, 3, 4, 5, TimeSpan.FromHours(-7)),
            CompletedAt = new DateTimeOffset(2031, 1, 2, 23, 59, 58, TimeSpan.FromHours(-7)),
        };

        using var document = await WriteAsync(Report(result));
        var metadata = document.RootElement.GetProperty("metadata");

        Assert.Equal("2031-01-03T06:59:58Z", metadata.GetProperty("timestamp").GetString());
        Assert.Equal("2031-01-02T10:04:05Z", Value(metadata, "qday:scan:startedAt"));
        Assert.Equal("2031-01-03T06:59:58Z", Value(metadata, "qday:scan:completedAt"));
    }

    [Fact]
    public async Task The_timestamp_is_not_the_time_of_writing()
    {
        var result = Result() with
        {
            StartedAt = new DateTimeOffset(2001, 2, 3, 4, 5, 6, TimeSpan.Zero),
            CompletedAt = new DateTimeOffset(2001, 2, 3, 4, 5, 7, TimeSpan.Zero),
        };

        using var document = await WriteAsync(Report(result));

        Assert.Equal("2001-02-03T04:05:07Z", document.RootElement.GetProperty("metadata").GetProperty("timestamp").GetString());
    }

    [Fact]
    public async Task The_timestamps_do_not_depend_on_the_culture()
    {
        var result = Result() with { CompletedAt = new DateTimeOffset(2031, 1, 2, 3, 4, 5, TimeSpan.Zero) };

        using (Culture("ar-SA"))
        {
            using var document = await WriteAsync(Report(result));

            Assert.Equal("2031-01-02T03:04:05Z", document.RootElement.GetProperty("metadata").GetProperty("timestamp").GetString());
        }
    }

    [Fact]
    public async Task The_tool_and_the_lifecycle_are_written_in_the_metadata()
    {
        using var document = await WriteAsync(new ScanReport(Result(), "9.8.7", "My Scanner"));
        var metadata = document.RootElement.GetProperty("metadata");

        var tool = metadata.GetProperty("tools").GetProperty("components")[0];
        Assert.Equal(["type", "name", "version"], Names(tool));
        Assert.Equal("application", tool.GetProperty("type").GetString());
        Assert.Equal("My Scanner", tool.GetProperty("name").GetString());
        Assert.Equal("9.8.7", tool.GetProperty("version").GetString());
        Assert.Equal("discovery", metadata.GetProperty("lifecycles")[0].GetProperty("phase").GetString());
        Assert.Equal(1, metadata.GetProperty("lifecycles").GetArrayLength());
        Assert.Equal(1, document.RootElement.GetProperty("version").GetInt32());
    }

    public static TheoryData<string, ScanStatus, int, int, int, string> Aggregates() => new()
    {
        { "complete with nothing listed", ScanStatus.Complete, 0, 0, 0, "unknown" },
        { "partial", ScanStatus.Partial, 0, 0, 0, "incomplete" },
        { "nothing scanned", ScanStatus.NothingScanned, 0, 0, 0, "incomplete" },
        { "unknown status", ScanStatus.Unknown, 0, 0, 0, "incomplete" },
        { "a status outside the enum", (ScanStatus)77, 0, 0, 0, "incomplete" },
        { "complete with a skipped resource", ScanStatus.Complete, 1, 0, 0, "incomplete" },
        { "complete with an unresolved target", ScanStatus.Complete, 0, 1, 0, "incomplete" },
        { "complete with a failed scope", ScanStatus.Complete, 0, 0, 1, "incomplete" },
        { "partial with everything listed", ScanStatus.Partial, 2, 2, 2, "incomplete" },
    };

    [Theory]
    [MemberData(nameof(Aggregates))]
    public async Task The_aggregate_is_incomplete_when_anything_was_not_covered_and_never_complete(
        string description,
        ScanStatus status,
        int skipped,
        int unresolved,
        int failedScopes,
        string expected)
    {
        var result = Result(
            skipped: [.. Enumerable.Range(0, skipped).Select(i => Skipped("/skipped/" + i))],
            unresolved: [.. Enumerable.Range(0, unresolved).Select(_ => Unresolved())]) with
        {
            Status = status,
            Scopes = [.. Enumerable.Range(0, failedScopes).Select(_ => Outcome(ScopeStatus.Failed)), Outcome(ScopeStatus.Completed)],
        };

        using var document = await WriteAsync(Report(result));
        var compositions = document.RootElement.GetProperty("compositions");

        Assert.True(1 == compositions.GetArrayLength(), description);
        Assert.True(expected == compositions[0].GetProperty("aggregate").GetString(), description);
        Assert.NotEqual("complete", compositions[0].GetProperty("aggregate").GetString());
    }

    [Fact]
    public async Task A_partial_scope_that_did_not_fail_does_not_make_a_complete_scan_incomplete()
    {
        var result = Result() with { Scopes = [Outcome(ScopeStatus.Partial), Outcome(ScopeStatus.Unknown), Outcome(ScopeStatus.Completed)] };

        using var document = await WriteAsync(Report(result));

        Assert.Equal("unknown", document.RootElement.GetProperty("compositions")[0].GetProperty("aggregate").GetString());
    }

    [Fact]
    public async Task An_empty_result_has_empty_components_and_dependencies_and_is_valid()
    {
        using var document = await WriteAsync(Report(Result()));

        Assert.Equal(JsonValueKind.Array, document.RootElement.GetProperty("components").ValueKind);
        Assert.Equal(0, document.RootElement.GetProperty("components").GetArrayLength());
        Assert.Equal(JsonValueKind.Array, document.RootElement.GetProperty("dependencies").ValueKind);
        Assert.Equal(0, document.RootElement.GetProperty("dependencies").GetArrayLength());
        Assert.Equal(1, document.RootElement.GetProperty("compositions").GetArrayLength());
    }


    [Fact]
    public async Task The_metadata_lists_the_status_the_dates_and_what_was_skipped_unresolved_or_failed()
    {
        var result = Result(
            skipped: [Skipped("/vault/one"), Skipped("/vault/two", errorCode: null)],
            unresolved: [Unresolved() with { Id = "sub-9" }]) with
        {
            Status = ScanStatus.Partial,
            Scopes = [Outcome(ScopeStatus.Completed, Scope("/scope/ok")), Outcome(ScopeStatus.Failed, Scope("/scope/bad")), Outcome(ScopeStatus.Failed, Scope("/scope/worse"))],
        };

        using var document = await WriteAsync(Report(result));
        var properties = document.RootElement.GetProperty("metadata").GetProperty("properties");

        Assert.Equal(
            [
                ("qday:scan:status", "Partial"),
                ("qday:scan:startedAt", "2030-01-01T00:00:00Z"),
                ("qday:scan:completedAt", "2030-01-01T00:01:00Z"),
                ("qday:scan:skippedResource", "/vault/one"),
                ("qday:scan:skippedResource", "/vault/two"),
                ("qday:scan:unresolvedTarget", "sub-9"),
                ("qday:scan:failedScope", "/scope/bad"),
                ("qday:scan:failedScope", "/scope/worse"),
                ("qday:milestones:asOf", "2026-12-12"),
            ],
            properties.EnumerateArray().Select(p => (p.GetProperty("name").GetString()!, p.GetProperty("value").GetString()!)).Take(9));

        // After them come the milestones of the catalog, with their scope (see MilestoneReportTests).
        Assert.All(properties.EnumerateArray().Skip(9), p => Assert.StartsWith("qday:milestone:", p.GetProperty("name").GetString(), StringComparison.Ordinal));
    }

    [Fact]
    public async Task Only_a_scope_that_failed_is_listed_as_a_failed_scope()
    {
        var result = Result() with
        {
            Scopes =
            [
                Outcome(ScopeStatus.Completed, Scope("/scope/completed")),
                Outcome(ScopeStatus.Partial, Scope("/scope/partial")),
                Outcome(ScopeStatus.Failed, Scope("/scope/failed-1")),
                Outcome(ScopeStatus.Failed, Scope("/scope/failed-2")),
                Outcome((ScopeStatus)99, Scope("/scope/outside")),
                Outcome(ScopeStatus.Unknown, Scope("/scope/unknown")),
            ],
        };

        using var document = await WriteAsync(Report(result));

        Assert.Equal(
            ["/scope/failed-1", "/scope/failed-2"],
            Values(document.RootElement.GetProperty("metadata"), "qday:scan:failedScope"));
    }

    [Fact]
    public async Task A_tool_version_of_1024_characters_is_written_as_the_version()
    {
        var version = new string('v', 1024);

        using var document = await WriteAsync(new ScanReport(Result(), version));

        var metadata = document.RootElement.GetProperty("metadata");
        Assert.Equal(version, metadata.GetProperty("tools").GetProperty("components")[0].GetProperty("version").GetString());
        Assert.Empty(Values(metadata, "qday:tool:version"));
        Assert.Equal("qday:scan:status", PropertyNames(metadata)[0]);
    }

    [Fact]
    public async Task A_tool_version_of_1025_characters_is_the_first_property_of_the_metadata_and_not_the_version()
    {
        var version = new string('v', 1024) + "w";

        using var document = await WriteAsync(new ScanReport(Result(), version));

        var metadata = document.RootElement.GetProperty("metadata");
        var tool = metadata.GetProperty("tools").GetProperty("components")[0];
        Assert.False(tool.TryGetProperty("version", out _));
        Assert.Equal(["type", "name"], Names(tool));
        Assert.Equal(["qday:tool:version", "qday:scan:status", "qday:scan:startedAt", "qday:scan:completedAt", "qday:milestones:asOf"], PropertyNames(metadata).Take(5));
        Assert.Equal(version, Value(metadata, "qday:tool:version"));
    }

    [Fact]
    public async Task The_limit_for_a_tool_version_counts_utf_16_code_units()
    {
        var fits = string.Concat(Enumerable.Repeat("\uD83D\uDE00", 512));

        using var small = await WriteAsync(new ScanReport(Result(), fits));
        using var large = await WriteAsync(new ScanReport(Result(), fits + "a"));

        Assert.Equal(1024, fits.Length);
        Assert.Equal(fits, small.RootElement.GetProperty("metadata").GetProperty("tools").GetProperty("components")[0].GetProperty("version").GetString());
        Assert.Equal(fits + "a", Value(large.RootElement.GetProperty("metadata"), "qday:tool:version"));
    }

    [Fact]
    public async Task The_status_outside_the_enum_is_written_as_a_number_of_the_invariant_culture()
    {
        var result = Result() with { Status = (ScanStatus)(-7) };

        using (Culture("ar-SA"))
        {
            using var document = await WriteAsync(Report(result));

            Assert.Equal("-7", Value(document.RootElement.GetProperty("metadata"), "qday:scan:status"));
        }
    }

    [Fact]
    public async Task The_reason_of_a_skipped_resource_is_not_in_the_document()
    {
        var result = Result(skipped: [Skipped("/vault/one", "SecretErrorCode")]);

        var text = Text(await BytesAsync(Report(result)));

        Assert.DoesNotContain("SecretErrorCode", text, StringComparison.Ordinal);
        Assert.DoesNotContain("Forbidden", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_document_is_written_in_a_stream_in_pieces_and_ends_with_one_line_feed()
    {
        var stream = new RecordingStream();

        await Writer().WriteAsync(CycloneDxFixedDocument.Report(), stream, Ct);

        Assert.Equal(CycloneDxFixedDocument.Text + "\n", Encoding.UTF8.GetString(stream.Bytes));
    }

    [Fact]
    public async Task A_large_report_with_algorithms_keeps_the_document_intact_across_many_drains()
    {
        var assets = Enumerable.Range(0, 3000)
            .Select(i => CertificateAsset("a" + i, Named("EC-P-256"), Named("SHA256withRSA")))
            .ToArray();
        var stream = new RecordingStream();

        await Writer().WriteAsync(ReportOf(assets), stream, Ct);

        Assert.True(stream.WriteCalls > 100, "writes: " + stream.WriteCalls);
        Assert.InRange(stream.MaxWriteLength, 1, ReportJson.MaxWriteBytes);
        using var document = Parse(Writer(), stream.Bytes);
        Assert.Equal(3000 * 2 + 2, document.RootElement.GetProperty("components").GetArrayLength());
    }
}

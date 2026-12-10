// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Text.Json;

using QDay.Core.Model;

using static QDay.Reporting.Tests.CsvTestSupport;
using static QDay.Reporting.Tests.JsonTestSupport;
using static QDay.Reporting.Tests.SarifTestSupport;

namespace QDay.Reporting.Tests;

public class SarifInvocationTests
{
    private const string IncompleteTail = "The findings cover only what could be read.";
    private const string NothingTail = "The absence of findings says nothing about the estate.";

    private static ScanReport Build(ScanStatus status, int skipped, int unresolved, int failed) => Report(
        Result(
            skipped: [.. Enumerable.Range(0, skipped).Select(i => Skipped("/skipped/" + i, "Code" + i))],
            unresolved: [.. Enumerable.Range(0, unresolved).Select(i => Unresolved() with { Id = "target-" + i, ErrorCode = i == 0 ? null : "Code" + i })]) with
        {
            Status = status,
            Scopes =
            [
                Outcome(ScopeStatus.Completed, Scope("/ok")),
                .. Enumerable.Range(0, failed).Select(i => Outcome(ScopeStatus.Failed, Scope("/failed/" + i), i == 0 ? null : "Error" + i)),
                Outcome(ScopeStatus.Partial, Scope("/partial")),
            ],
        });

    // Status, skipped, unresolved, failed scopes, execution successful, level of the summary (null: no summary), the text is the "incomplete" one.
    public static TheoryData<ScanStatus, int, int, int, bool, string?, bool> Table() => new()
    {
        { ScanStatus.Complete, 0, 0, 0, true, null, true },
        { ScanStatus.Partial, 1, 0, 0, true, "warning", true },
        { ScanStatus.Partial, 0, 0, 1, false, "error", true },
        { ScanStatus.NothingScanned, 0, 1, 0, false, "error", false },
        { ScanStatus.NothingScanned, 0, 0, 0, false, "error", false },
        { ScanStatus.Complete, 1, 0, 0, true, "warning", true },
        { ScanStatus.Complete, 0, 2, 0, true, "warning", true },
        { ScanStatus.Complete, 0, 0, 2, false, "error", true },
        { ScanStatus.Partial, 0, 0, 0, true, "warning", true },
        { ScanStatus.Partial, 2, 3, 1, false, "error", true },
        { ScanStatus.NothingScanned, 2, 3, 2, false, "error", false },
        { ScanStatus.Unknown, 0, 0, 0, false, "error", false },
        { (ScanStatus)99, 0, 0, 0, false, "error", false },
        { (ScanStatus)(-1), 1, 0, 0, false, "error", false },
    };

    [Theory]
    [MemberData(nameof(Table))]
    public async Task The_invocation_says_how_the_scan_went(ScanStatus status, int skipped, int unresolved, int failed, bool successful, string? summaryLevel, bool incompleteText)
    {
        using var document = await WriteAsync(Build(status, skipped, unresolved, failed));

        var notifications = Notifications(document).EnumerateArray().ToArray();
        var ids = notifications.Select(n => n.GetProperty("descriptor").GetProperty("id").GetString()).ToArray();
        var summaries = summaryLevel is null ? 0 : 1;

        Assert.Equal(successful, Invocation(document).GetProperty("executionSuccessful").GetBoolean());
        Assert.Equal(
            [.. Enumerable.Repeat("QDAY9001", summaries), .. Enumerable.Repeat("QDAY9002", skipped), .. Enumerable.Repeat("QDAY9003", unresolved), .. Enumerable.Repeat("QDAY9004", failed)],
            ids);
        if (summaryLevel is not null)
        {
            Assert.Equal(summaryLevel, notifications[0].GetProperty("level").GetString());
            var counts = string.Create(CultureInfo.InvariantCulture, $"Skipped resources: {skipped}. Unresolved targets: {unresolved}. Failed scopes: {failed}. ");
            var expected = incompleteText
                ? "The scan is incomplete. " + counts + IncompleteTail
                : "The scan read nothing. " + counts + NothingTail;
            Assert.Equal(expected, notifications[0].GetProperty("message").GetProperty("text").GetString());
            Assert.False(notifications[0].TryGetProperty("properties", out _));
            Assert.False(notifications[0].TryGetProperty("locations", out _));
        }

        // A notification of level error exists only when the run did not succeed.
        if (successful)
        {
            Assert.DoesNotContain(notifications, n => n.GetProperty("level").GetString() == "error");
        }

        // Every descriptor index points at the descriptor with that id.
        var descriptors = Run(document).GetProperty("tool").GetProperty("driver").GetProperty("notifications");
        foreach (var notification in notifications)
        {
            var descriptor = notification.GetProperty("descriptor");
            Assert.Equal(
                descriptor.GetProperty("id").GetString(),
                descriptors[descriptor.GetProperty("index").GetInt32()].GetProperty("id").GetString());
        }
    }

    [Fact]
    public async Task A_skipped_resource_is_a_warning_with_its_location_and_its_properties()
    {
        using var document = await WriteAsync(Build(ScanStatus.Partial, 2, 0, 0));

        var notification = Notifications(document)[1];
        Assert.Equal(["descriptor", "level", "message", "locations", "properties"], notification.EnumerateObject().Select(p => p.Name));
        Assert.Equal(1, notification.GetProperty("descriptor").GetProperty("index").GetInt32());
        Assert.Equal("warning", notification.GetProperty("level").GetString());
        Assert.Equal(
            "Skipped Microsoft.KeyVault/vaults '/skipped/0': Forbidden. Error code: Code0.",
            notification.GetProperty("message").GetProperty("text").GetString());
        var location = notification.GetProperty("locations")[0].GetProperty("logicalLocations")[0];
        Assert.Equal(["fullyQualifiedName", "kind"], location.EnumerateObject().Select(p => p.Name));
        Assert.Equal("/skipped/0", location.GetProperty("fullyQualifiedName").GetString());
        Assert.Equal("resource", location.GetProperty("kind").GetString());
        var properties = notification.GetProperty("properties");
        Assert.Equal(["provider", "resourceType", "resourceId", "reason", "errorCode"], properties.EnumerateObject().Select(p => p.Name));
        Assert.Equal("azure", properties.GetProperty("provider").GetString());
        Assert.Equal("Microsoft.KeyVault/vaults", properties.GetProperty("resourceType").GetString());
        Assert.Equal("/skipped/0", properties.GetProperty("resourceId").GetString());
        Assert.Equal("Forbidden", properties.GetProperty("reason").GetString());
        Assert.Equal("Code0", properties.GetProperty("errorCode").GetString());
        Assert.Equal("Skipped Microsoft.KeyVault/vaults '/skipped/1': Forbidden. Error code: Code1.", Notifications(document)[2].GetProperty("message").GetProperty("text").GetString());
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public async Task A_skipped_resource_without_an_error_code_has_no_error_code_sentence_and_no_error_code_property(string? errorCode)
    {
        using var document = await WriteAsync(Report(Result(skipped: [Skipped("/r", errorCode)]) with { Status = ScanStatus.Partial }));

        var notification = Notifications(document)[1];
        Assert.Equal("Skipped Microsoft.KeyVault/vaults '/r': Forbidden.", notification.GetProperty("message").GetProperty("text").GetString());
        Assert.Equal(errorCode is not null, notification.GetProperty("properties").TryGetProperty("errorCode", out _));
    }

    [Fact]
    public async Task A_skipped_resource_without_a_resource_id_has_no_location()
    {
        using var document = await WriteAsync(Report(Result(skipped: [Skipped(string.Empty)]) with { Status = ScanStatus.Partial }));

        Assert.False(Notifications(document)[1].TryGetProperty("locations", out _));
    }

    [Fact]
    public async Task An_unresolved_target_is_a_warning_without_a_location()
    {
        using var document = await WriteAsync(Build(ScanStatus.Partial, 0, 2, 0));

        var first = Notifications(document)[1];
        Assert.Equal(["descriptor", "level", "message", "properties"], first.EnumerateObject().Select(p => p.Name));
        Assert.Equal("QDAY9003", first.GetProperty("descriptor").GetProperty("id").GetString());
        Assert.Equal(2, first.GetProperty("descriptor").GetProperty("index").GetInt32());
        Assert.Equal("warning", first.GetProperty("level").GetString());
        Assert.Equal("Could not resolve subscription 'target-0': NotFound.", first.GetProperty("message").GetProperty("text").GetString());
        Assert.Equal(["provider", "kind", "id", "reason"], first.GetProperty("properties").EnumerateObject().Select(p => p.Name));
        var second = Notifications(document)[2];
        Assert.Equal("Could not resolve subscription 'target-1': NotFound. Error code: Code1.", second.GetProperty("message").GetProperty("text").GetString());
        Assert.Equal(["provider", "kind", "id", "reason", "errorCode"], second.GetProperty("properties").EnumerateObject().Select(p => p.Name));
        Assert.Equal("Code1", second.GetProperty("properties").GetProperty("errorCode").GetString());
    }

    [Fact]
    public async Task A_failed_scope_is_an_error_without_a_location_and_a_scope_that_did_not_fail_is_not_reported()
    {
        using var document = await WriteAsync(Build(ScanStatus.Partial, 0, 0, 2));

        Assert.Equal(3, Notifications(document).GetArrayLength());
        var first = Notifications(document)[1];
        Assert.Equal(["descriptor", "level", "message", "properties"], first.EnumerateObject().Select(p => p.Name));
        Assert.Equal("QDAY9004", first.GetProperty("descriptor").GetProperty("id").GetString());
        Assert.Equal(3, first.GetProperty("descriptor").GetProperty("index").GetInt32());
        Assert.Equal("error", first.GetProperty("level").GetString());
        Assert.Equal("The analyzer azure.keyvault.certificates failed on subscription '/failed/0'.", first.GetProperty("message").GetProperty("text").GetString());
        Assert.Equal(["provider", "scopeKind", "scopeId", "analyzer"], first.GetProperty("properties").EnumerateObject().Select(p => p.Name));
        Assert.Equal("/failed/0", first.GetProperty("properties").GetProperty("scopeId").GetString());
        var second = Notifications(document)[2];
        Assert.Equal("The analyzer azure.keyvault.certificates failed on subscription '/failed/1'. Error code: Error1.", second.GetProperty("message").GetProperty("text").GetString());
        Assert.Equal(["provider", "scopeKind", "scopeId", "analyzer", "errorCode"], second.GetProperty("properties").EnumerateObject().Select(p => p.Name));
        Assert.Equal("azure.keyvault.certificates", second.GetProperty("properties").GetProperty("analyzer").GetString());
    }

    [Fact]
    public async Task The_notifications_are_in_the_order_summary_skipped_unresolved_failed()
    {
        using var document = await WriteAsync(Build(ScanStatus.Partial, 2, 2, 2));

        Assert.Equal(
            ["QDAY9001", "QDAY9002", "QDAY9002", "QDAY9003", "QDAY9003", "QDAY9004", "QDAY9004"],
            Notifications(document).EnumerateArray().Select(n => n.GetProperty("descriptor").GetProperty("id").GetString()));
    }

    [Fact]
    public async Task A_reason_outside_the_enum_is_written_as_a_number_with_the_invariant_culture()
    {
        var result = Result(skipped: [Skipped() with { Reason = (SkipReason)(-9) }], unresolved: [Unresolved() with { Reason = (SkipReason)99 }]) with { Status = ScanStatus.Partial };
        using var document = await WriteAsync(Report(result));

        Assert.Contains("': -9. Error code", Notifications(document)[1].GetProperty("message").GetProperty("text").GetString(), StringComparison.Ordinal);
        Assert.Equal("-9", Notifications(document)[1].GetProperty("properties").GetProperty("reason").GetString());
        Assert.Contains("': 99. Error code", Notifications(document)[2].GetProperty("message").GetProperty("text").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_dates_of_the_invocation_are_the_start_and_the_end_of_the_scan_in_utc()
    {
        var result = Result() with
        {
            StartedAt = new DateTimeOffset(2026, 12, 10, 10, 15, 30, TimeSpan.FromHours(2)),
            CompletedAt = new DateTimeOffset(2026, 12, 10, 3, 16, 45, TimeSpan.FromHours(-5)),
        };
        using var document = await WriteAsync(Report(result));

        Assert.Equal("2026-12-10T08:15:30Z", Invocation(document).GetProperty("startTimeUtc").GetString());
        Assert.Equal("2026-12-10T08:16:45Z", Invocation(document).GetProperty("endTimeUtc").GetString());
        Assert.Equal(JsonValueKind.True, Invocation(document).GetProperty("executionSuccessful").ValueKind);
    }
}

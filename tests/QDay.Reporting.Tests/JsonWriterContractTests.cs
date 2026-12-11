// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Text.Json;

using static QDay.Reporting.Tests.CsvTestSupport;
using static QDay.Reporting.Tests.JsonTestSupport;

namespace QDay.Reporting.Tests;

/// <summary>
/// The contract of <see cref="ReportWriter.WriteAsync"/> and the bytes every JSON writer produces. A test class for a JSON writer
/// derives from this one and says which writer it is; the tests of the contract then run for it.
/// </summary>
public abstract class JsonWriterContractTests
{
    protected abstract ReportWriter CreateWriter();

    [Fact]
    public void A_null_report_throws_at_the_call()
    {
        using var stream = new MemoryStream();

        var exception = Assert.Throws<ArgumentNullException>(() => { _ = CreateWriter().WriteAsync(null!, stream, Ct); });

        Assert.Equal("report", exception.ParamName);
    }

    [Fact]
    public void A_null_stream_throws_at_the_call()
    {
        var exception = Assert.Throws<ArgumentNullException>(() => { _ = CreateWriter().WriteAsync(FixedReport(), null!, Ct); });

        Assert.Equal("output", exception.ParamName);
    }

    [Fact]
    public void A_stream_that_cannot_be_written_to_throws_at_the_call()
    {
        using var stream = new MemoryStream([], writable: false);

        var exception = Assert.Throws<ArgumentException>(() => { _ = CreateWriter().WriteAsync(FixedReport(), stream, Ct); });

        Assert.Equal("output", exception.ParamName);
    }

    [Fact]
    public void An_already_cancelled_token_gives_a_cancelled_task_and_the_stream_is_not_touched()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var stream = new RecordingStream();

        var task = CreateWriter().WriteAsync(FixedReport(), stream, cts.Token);

        Assert.True(task.IsCanceled);
        Assert.Equal(0, stream.WriteCalls);
        Assert.Equal(0, stream.FlushCalls);
    }

    [Fact]
    public async Task The_first_error_wins_when_every_write_and_flush_throws_a_new_exception()
    {
        var stream = new ThrowingStream();

        var thrown = await Assert.ThrowsAnyAsync<Exception>(() => CreateWriter().WriteAsync(FixedReport(), stream, Ct));

        Assert.Same(stream.Thrown[0], thrown);
        Assert.Single(stream.Thrown);
    }

    [Fact]
    public async Task The_first_error_wins_in_a_large_report_too()
    {
        var stream = new ThrowingStream();

        var thrown = await Assert.ThrowsAnyAsync<Exception>(() => CreateWriter().WriteAsync(LargeReport(5000), stream, Ct));

        Assert.Same(stream.Thrown[0], thrown);
        Assert.Single(stream.Thrown);
    }

    [Fact]
    public async Task After_a_cancellation_in_the_middle_nothing_more_is_written_or_flushed()
    {
        using var cts = new CancellationTokenSource();
        var stream = new CancelOnWriteStream(cts);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => CreateWriter().WriteAsync(LargeReport(5000), stream, cts.Token));

        Assert.Equal(2, stream.WriteCalls);
        Assert.Equal(0, stream.FlushCalls);
    }

    [Fact]
    public async Task A_stream_that_ignores_the_token_sees_no_write_after_a_cancellation_in_write_3_of_a_huge_value()
    {
        using var cts = new CancellationTokenSource();
        var stream = new CancelOnWriteStream(cts, cancelOnWrite: 3);
        var report = new ScanReport(FixedReport().Result, "1.2.3", new string('a', 2_000_000));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => CreateWriter().WriteAsync(report, stream, cts.Token));

        Assert.Equal(3, stream.WriteCalls);
        Assert.Equal(0, stream.FlushCalls);
    }

    [Fact]
    public async Task A_stream_that_ignores_the_token_is_not_flushed_after_a_cancellation_in_the_last_write_of_a_small_report()
    {
        var counted = new RecordingStream();
        await CreateWriter().WriteAsync(FixedReport(), counted, Ct);
        using var cts = new CancellationTokenSource();
        var stream = new CancelOnWriteStream(cts, cancelOnWrite: counted.WriteCalls);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => CreateWriter().WriteAsync(FixedReport(), stream, cts.Token));

        Assert.Equal(counted.WriteCalls, stream.WriteCalls);
        Assert.Equal(0, stream.FlushCalls);
    }

    [Fact]
    public async Task A_cancellation_inside_the_last_write_is_noticed_the_call_is_cancelled_and_the_report_in_the_stream_is_complete()
    {
        var (stream, expected, thrown) = await WriteWithCancellationInTheLastWriteAsync(CreateWriter(), LargeReport(2000));

        // What a JSON writer does today (the text writers complete instead): it looks at the token once more after its last write, so the
        // call is cancelled and the stream is not flushed. The bytes that were written are the whole report.
        Assert.IsAssignableFrom<OperationCanceledException>(thrown);
        Assert.True(stream.WriteCalls > 1);
        Assert.Equal(expected, stream.Bytes);
        Assert.Equal(0, stream.FlushCalls);
    }

    [Fact]
    public async Task A_flush_that_never_completes_does_not_hold_up_a_call_cancelled_in_the_middle()
    {
        using var cts = new CancellationTokenSource();
        var stream = new CancelOnWriteStream(cts) { FlushNeverCompletes = true };

        // The ten seconds are only a net that turns a hang (a flush made after the cancellation) into a failure.
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => CreateWriter().WriteAsync(LargeReport(5000), stream, cts.Token).WaitAsync(TimeSpan.FromSeconds(10), Ct));

        Assert.Equal(0, stream.FlushCalls);
    }

    [Fact]
    public async Task The_token_reaches_the_stream_write_in_the_middle_of_a_report()
    {
        using var cts = new CancellationTokenSource();
        var stream = new BlockingStream();

        var task = CreateWriter().WriteAsync(LargeReport(5000), stream, cts.Token);
        await stream.Entered.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task.WaitAsync(TimeSpan.FromSeconds(10), Ct));
    }

    [Fact]
    public async Task The_token_reaches_the_last_stream_write()
    {
        using var cts = new CancellationTokenSource();
        var stream = new BlockingStream();

        var task = CreateWriter().WriteAsync(FixedReport(), stream, cts.Token);
        await stream.Entered.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task.WaitAsync(TimeSpan.FromSeconds(10), Ct));
        Assert.Equal(0, stream.FlushCalls);
    }

    [Fact]
    public async Task The_token_reaches_the_final_flush()
    {
        using var cts = new CancellationTokenSource();
        var stream = new BlockingStream(blockFlush: true);

        var task = CreateWriter().WriteAsync(FixedReport(), stream, cts.Token);
        await stream.Entered.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task.WaitAsync(TimeSpan.FromSeconds(10), Ct));
        Assert.Equal(1, stream.FlushCalls);
    }

    [Fact]
    public async Task The_stream_is_flushed_exactly_once_on_success_left_open_and_never_sought()
    {
        var stream = new RecordingStream();

        await CreateWriter().WriteAsync(LargeReport(2000), stream, Ct);

        Assert.Equal(1, stream.FlushCalls);
        Assert.Equal(1, stream.FlushesAfterLastWrite);
        Assert.False(stream.Disposed);
        Assert.False(stream.SeekAttempted);
        Assert.False(stream.CanSeek);
        using var document = Parse(CreateWriter(), stream.Bytes);
        Assert.Equal(JsonValueKind.Object, document.RootElement.ValueKind);
    }

    [Fact]
    public async Task The_bytes_have_no_byte_order_mark_are_ascii_have_no_carriage_return_and_end_with_one_line_feed()
    {
        var bytes = await WriteBytesAsync(CreateWriter(), FixedReport());

        AssertBytes(bytes);
        using var document = JsonDocument.Parse(bytes);
        Assert.Equal(JsonValueKind.Object, document.RootElement.ValueKind);
        Assert.Equal((byte)'{', bytes[0]);
        Assert.EndsWith("}\n", Text(bytes), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_document_is_indented_with_two_spaces_and_line_feeds()
    {
        var text = Text(await WriteBytesAsync(CreateWriter(), FixedReport()));

        Assert.StartsWith("{\n  \"", text, StringComparison.Ordinal);
        Assert.DoesNotContain("\t", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_same_report_written_twice_has_the_same_shape_and_a_document_that_parses()
    {
        using var first = await WriteAndParseAsync(CreateWriter(), FixedReport());
        using var second = await WriteAndParseAsync(CreateWriter(), FixedReport());

        Assert.Equal(first.RootElement.GetProperty("version").GetRawText(), second.RootElement.GetProperty("version").GetRawText());
    }

    [Fact]
    public async Task A_large_report_is_written_in_many_small_pieces()
    {
        var stream = new RecordingStream();

        await CreateWriter().WriteAsync(LargeReport(20_000), stream, Ct);

        Assert.True(stream.WriteCalls > 100, "writes: " + stream.WriteCalls);
        Assert.InRange(stream.MaxWriteLength, 1, ReportJson.MaxWriteBytes);
        using var document = Parse(CreateWriter(), stream.Bytes);
        Assert.Equal(JsonValueKind.Object, document.RootElement.ValueKind);
    }

    [Fact]
    public async Task A_single_value_of_two_million_characters_is_still_written_in_pieces()
    {
        var stream = new RecordingStream();
        var report = new ScanReport(FixedReport().Result, "1.2.3", new string('a', 2_000_000));

        await CreateWriter().WriteAsync(report, stream, Ct);

        Assert.True(stream.WriteCalls > 60, "writes: " + stream.WriteCalls);
        Assert.InRange(stream.MaxWriteLength, 1, ReportJson.MaxWriteBytes);
        using var document = Parse(CreateWriter(), stream.Bytes);
        Assert.Equal(JsonValueKind.Object, document.RootElement.ValueKind);
        Assert.Contains(new string('a', 2_000_000), Text(stream.Bytes), StringComparison.Ordinal);
    }

    // The expected bytes are written under the invariant culture, not under the culture the test run happens to have.
    private async Task<byte[]> WriteUnderInvariantCultureAsync(ScanReport report)
    {
        using (new CultureScope(CultureInfo.InvariantCulture))
        {
            return await WriteBytesAsync(CreateWriter(), report);
        }
    }

    [Theory]
    [InlineData("tr-TR")]
    [InlineData("de-DE")]
    [InlineData("ar-SA")]
    public async Task The_bytes_do_not_change_under_another_culture(string name)
    {
        var report = NegativeNumbersReport();
        var expected = await WriteUnderInvariantCultureAsync(report);

        byte[] actual;
        using (Culture(name))
        {
            actual = await WriteBytesAsync(CreateWriter(), report);
        }

        Assert.Equal(expected, actual);
        using var document = Parse(CreateWriter(), actual);
        Assert.Contains("-5", Text(actual), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_bytes_do_not_change_under_a_culture_with_another_negative_sign()
    {
        var report = NegativeNumbersReport();
        var expected = await WriteUnderInvariantCultureAsync(report);
        var culture = (CultureInfo)CultureInfo.GetCultureInfo("sv-SE").Clone();
        culture.NumberFormat.NegativeSign = "\u2212";

        byte[] actual;
        using (new CultureScope(culture))
        {
            actual = await WriteBytesAsync(CreateWriter(), report);
        }

        Assert.Equal(expected, actual);
        Assert.DoesNotContain("\u2212", Text(actual), StringComparison.Ordinal);
    }
}

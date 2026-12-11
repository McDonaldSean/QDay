// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Text;

using static QDay.Reporting.Tests.CsvTestSupport;
using static QDay.Reporting.Tests.HtmlTestSupport;
using static QDay.Reporting.Tests.MarkdownTestSupport;

namespace QDay.Reporting.Tests;

public class HtmlWriterContractTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    private static ScanReport ReportWithDescription(string description) =>
        Report(Result([Asset("a")], [Finding("a") with { Description = description }]));

    private static ScanReport ManyFindings(int count) =>
        Report(Result([Asset("a")], [.. Enumerable.Range(0, count).Select(i => Finding("a", "QDAY1001", i))]));

    private static async Task<byte[]> WriteWithAsync(ReportWriter writer, ScanReport report)
    {
        using var stream = new MemoryStream();
        await writer.WriteAsync(report, stream, Ct);
        return stream.ToArray();
    }

    [Fact]
    public async Task The_bytes_are_utf8_without_a_byte_order_mark_with_lf_lines_and_one_lf_at_the_end()
    {
        var bytes = await WriteHtmlBytesAsync(FixedReport());

        Assert.False(bytes.AsSpan().StartsWith(Encoding.UTF8.GetPreamble()));
        Assert.DoesNotContain((byte)'\r', bytes);
        Assert.StartsWith("<!DOCTYPE html>\n", StrictUtf8.GetString(bytes), StringComparison.Ordinal);
        Assert.EndsWith("</html>\n", StrictUtf8.GetString(bytes), StringComparison.Ordinal);
        Assert.Equal((byte)'\n', bytes[^1]);
        Assert.NotEqual((byte)'\n', bytes[^2]);
    }

    [Fact]
    public async Task Non_ascii_text_round_trips_as_utf8_inside_a_bdi()
    {
        const string Name = "Z\u00FCrich \u65E5\u672C\u8A9E \uD83D\uDE00";
        var result = Result([Asset("a", Name)], [Finding("a")]);

        var bytes = await WriteHtmlBytesAsync(Report(result));

        Assert.True(bytes.AsSpan().IndexOf(Encoding.UTF8.GetBytes("<bdi>" + Name + "</bdi>")) >= 0);
        Assert.Contains(Name, BdiTexts(StrictUtf8.GetString(bytes)));
    }

    [Theory]
    [InlineData("")]
    [InlineData("a")]
    public async Task A_long_text_of_surrogate_pairs_is_written_whole_wherever_a_piece_ends(string prefix)
    {
        // With one character in front, a surrogate pair lies across the end of a piece of the writer in one of the two reports.
        var text = prefix + string.Concat(Enumerable.Repeat("\uD83D\uDE00", 10_000));

        var document = await WriteHtmlAsync(ReportWithDescription(text));

        Assert.Contains("<p><bdi>" + text + "</bdi></p>\n", document, StringComparison.Ordinal);
        Assert.Contains(text, BdiTexts(document));
    }

    [Fact]
    public async Task The_same_report_written_twice_gives_the_same_bytes()
    {
        var first = await WriteHtmlBytesAsync(FixedReport());
        var second = await WriteHtmlBytesAsync(FixedReport());

        Assert.Equal(first, second);
    }

    [Fact]
    public async Task Two_reports_written_at_the_same_time_on_the_same_writer_give_the_bytes_of_one_after_the_other()
    {
        var writer = new HtmlReportWriter();
        var one = FixedReport();
        var two = NegativeReport();
        var expectedOne = await WriteHtmlBytesAsync(one);
        var expectedTwo = await WriteHtmlBytesAsync(two);

        for (var round = 0; round < 20; round++)
        {
            var first = Task.Run(() => WriteWithAsync(writer, one), Ct);
            var second = Task.Run(() => WriteWithAsync(writer, two), Ct);
            await Task.WhenAll(first, second).WaitAsync(TimeSpan.FromSeconds(30), Ct);

            Assert.Equal(expectedOne, await first);
            Assert.Equal(expectedTwo, await second);
        }
    }

    [Theory]
    [InlineData("tr-TR")]
    [InlineData("de-DE")]
    [InlineData("ar-SA")]
    public async Task The_bytes_do_not_change_under_another_culture(string name)
    {
        foreach (var report in new[] { FixedReport(), NegativeReport() })
        {
            byte[] expected;
            using (new CultureScope(CultureInfo.InvariantCulture))
            {
                expected = await WriteHtmlBytesAsync(report);
            }

            byte[] actual;
            using (Culture(name))
            {
                actual = await WriteHtmlBytesAsync(report);
            }

            Assert.Equal(expected, actual);
        }
    }

    [Fact]
    public async Task Numbers_and_enums_outside_the_enum_do_not_use_the_sign_of_the_culture()
    {
        var report = NegativeReport();
        byte[] expected;
        using (new CultureScope(CultureInfo.InvariantCulture))
        {
            expected = await WriteHtmlBytesAsync(report);
        }

        var culture = (CultureInfo)CultureInfo.GetCultureInfo("sv-SE").Clone();
        culture.NumberFormat.NegativeSign = "\u2212";
        byte[] actual;
        using (new CultureScope(culture))
        {
            actual = await WriteHtmlBytesAsync(report);
        }

        Assert.Equal(expected, actual);
        var text = StrictUtf8.GetString(actual);
        Assert.Contains("<tbody data-p=\"-1\" data-e=\"-4\" data-r=\"-5\">", text, StringComparison.Ordinal);
        Assert.Contains("<td class=\"n\">-5</td>", text, StringComparison.Ordinal);
        Assert.Contains("<td class=\"n\">-3</td>", text, StringComparison.Ordinal);
        Assert.Contains("<tr><td>Valid beyond -5</td><td class=\"n\">-17</td></tr>\n", text, StringComparison.Ordinal);
        Assert.Contains("critical -91, high -71, medium -51, low -9.", text, StringComparison.Ordinal);
        Assert.Contains("<td class=\"n\">-12</td><td class=\"n\">-1</td><td class=\"n\">-2</td>", text, StringComparison.Ordinal);
        Assert.DoesNotContain("\u2212", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_stream_is_flushed_exactly_once_and_left_open_and_never_sought()
    {
        var stream = new RecordingStream();

        await new HtmlReportWriter().WriteAsync(LargeMarkdownReport(3000), stream, Ct);

        Assert.Equal(1, stream.FlushCalls);
        Assert.Equal(1, stream.FlushesAfterLastWrite);
        Assert.False(stream.Disposed);
        Assert.False(stream.SeekAttempted);
    }

    [Fact]
    public async Task No_single_write_to_the_stream_is_larger_than_64_kb()
    {
        var findings = Enumerable.Range(0, 3000).Select(i => Finding("a", "QDAY1001", i) with { Description = i == 7 ? new string('\u65E5', 300_000) : "d" });
        var stream = new RecordingStream();

        await new HtmlReportWriter().WriteAsync(Report(Result([Asset("a")], [.. findings])), stream, Ct);

        Assert.True(stream.WriteCalls > 1);
        Assert.InRange(stream.MaxWriteLength, 1, 64 * 1024);
        Assert.True(stream.Bytes.Length > 900_000);
    }

    [Fact]
    public async Task A_cancellation_in_the_middle_of_many_findings_ends_the_call_and_nothing_more_is_written_or_flushed()
    {
        using var cts = new CancellationTokenSource();
        var stream = new CancelOnSecondWriteStream(cts);

        // The writer notices the cancellation itself, before a piece: the exception is a plain OperationCanceledException. A StreamWriter that
        // noticed it first would throw a TaskCanceledException.
        await Assert.ThrowsAsync<OperationCanceledException>(() => new HtmlReportWriter().WriteAsync(ManyFindings(5000), stream, cts.Token));

        Assert.Equal(2, stream.WriteCalls);
        Assert.Equal(0, stream.FlushCalls);
    }

    [Fact]
    public async Task A_cancellation_in_the_middle_of_one_very_long_part_ends_the_call_and_nothing_more_is_written_or_flushed()
    {
        using var cts = new CancellationTokenSource();
        var stream = new CancelOnSecondWriteStream(cts);

        // As above: the writer looks at the token between two pieces of the one long part, so the exception is not the one of a StreamWriter.
        await Assert.ThrowsAsync<OperationCanceledException>(() => new HtmlReportWriter().WriteAsync(ReportWithDescription(new string('x', 2_000_000)), stream, cts.Token));

        Assert.Equal(2, stream.WriteCalls);
        Assert.Equal(0, stream.FlushCalls);
    }

    [Fact]
    public async Task A_cancellation_inside_the_last_write_may_come_too_late_and_the_call_then_completes_with_the_whole_report()
    {
        var (stream, expected, thrown) = await WriteWithCancellationInTheLastWriteAsync(new HtmlReportWriter(), ManyFindings(5000));

        // The stream ignores the token, so only the writer could notice the cancellation, and after the last write it has nothing left to
        // write: the call succeeds, the report is complete and the stream was flushed once, after the last write.
        Assert.Null(thrown);
        Assert.True(stream.WriteCalls > 1);
        Assert.Equal(expected, stream.Bytes);
        Assert.Equal(1, stream.FlushCalls);
        Assert.Equal(1, stream.FlushesAfterLastWrite);
    }

    [Fact]
    public async Task A_flush_that_never_completes_does_not_hold_up_a_call_cancelled_in_the_middle()
    {
        using var cts = new CancellationTokenSource();
        var stream = new CancelOnSecondWriteStream(cts) { FlushNeverCompletes = true };

        // The ten seconds are only a net that turns a hang (a flush made after the cancellation) into a failure.
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => new HtmlReportWriter().WriteAsync(ManyFindings(5000), stream, cts.Token).WaitAsync(TimeSpan.FromSeconds(10), Ct));

        Assert.Equal(0, stream.FlushCalls);
    }

    [Fact]
    public async Task A_token_that_is_cancelled_before_the_call_gives_a_cancelled_task_and_the_stream_is_not_touched()
    {
        var stream = new RecordingStream();

        var task = new HtmlReportWriter().WriteAsync(FixedReport(), stream, new CancellationToken(true));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task);
        Assert.Equal(0, stream.WriteCalls);
        Assert.Equal(0, stream.FlushCalls);
    }

    [Fact]
    public async Task The_token_reaches_the_stream_write()
    {
        using var cts = new CancellationTokenSource();
        var stream = new BlockingStream { BlockWrite = true };

        var task = new HtmlReportWriter().WriteAsync(ManyFindings(5000), stream, cts.Token);
        await stream.Entered.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task.WaitAsync(TimeSpan.FromSeconds(10), Ct));
    }

    [Fact]
    public async Task The_token_reaches_the_final_flush()
    {
        using var cts = new CancellationTokenSource();
        var stream = new BlockingStream { BlockWrite = false };

        var task = new HtmlReportWriter().WriteAsync(FixedReport(), stream, cts.Token);
        await stream.Entered.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task.WaitAsync(TimeSpan.FromSeconds(10), Ct));
        Assert.True(stream.WriteCalls > 0);
    }

    [Fact]
    public async Task The_first_error_wins_when_every_write_and_flush_throws_a_new_exception()
    {
        var stream = new ThrowingStream();

        var thrown = await Assert.ThrowsAnyAsync<Exception>(() => new HtmlReportWriter().WriteAsync(ManyFindings(5000), stream, Ct));

        Assert.Same(stream.Thrown[0], thrown);
        Assert.Single(stream.Thrown);
    }

    [Fact]
    public async Task The_first_error_wins_in_a_small_report_too()
    {
        var stream = new ThrowingStream();

        var thrown = await Assert.ThrowsAnyAsync<Exception>(() => new HtmlReportWriter().WriteAsync(Report(Result()), stream, Ct));

        Assert.Same(stream.Thrown[0], thrown);
        Assert.Single(stream.Thrown);
    }

    [Fact]
    public void A_null_report_and_a_null_stream_throw_at_the_call()
    {
        using var stream = new MemoryStream();

        Assert.Equal("report", Assert.Throws<ArgumentNullException>(() => { _ = new HtmlReportWriter().WriteAsync(null!, stream, Ct); }).ParamName);
        Assert.Equal("output", Assert.Throws<ArgumentNullException>(() => { _ = new HtmlReportWriter().WriteAsync(Report(Result()), null!, Ct); }).ParamName);
    }

    [Fact]
    public void The_format_and_the_default_file_name_are_html()
    {
        var writer = new HtmlReportWriter();

        Assert.Equal("html", writer.Format);
        Assert.Equal("qday-report.html", writer.DefaultFileName);
    }

    [Fact]
    public void Find_gives_the_html_writer_for_html_in_any_case_and_it_is_the_fourth_of_all()
    {
        Assert.IsType<HtmlReportWriter>(ReportWriters.Find("html"));
        Assert.IsType<HtmlReportWriter>(ReportWriters.Find("HTML"));
        using (Culture("tr-TR"))
        {
            Assert.IsType<HtmlReportWriter>(ReportWriters.Find("Html"));
        }

        Assert.Same(ReportWriters.All[3], ReportWriters.Find("html"));
    }

    private abstract class TestStream : Stream
    {
        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Flush() => FlushAsync(CancellationToken.None).GetAwaiter().GetResult();

        public override void Write(byte[] buffer, int offset, int count) =>
            WriteAsync(buffer.AsMemory(offset, count), CancellationToken.None).AsTask().GetAwaiter().GetResult();
    }

    private sealed class ThrowingStream : TestStream
    {
        public List<Exception> Thrown { get; } = [];

        public override Task FlushAsync(CancellationToken cancellationToken) => Task.FromException(Next());

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromException(Next());

        private InvalidOperationException Next()
        {
            var exception = new InvalidOperationException("failure " + (Thrown.Count + 1));
            Thrown.Add(exception);
            return exception;
        }
    }

    private sealed class CancelOnSecondWriteStream(CancellationTokenSource source) : TestStream
    {
        public int WriteCalls { get; private set; }

        public int FlushCalls { get; private set; }

        public bool FlushNeverCompletes { get; init; }

        public override Task FlushAsync(CancellationToken cancellationToken)
        {
            FlushCalls++;
            return FlushNeverCompletes ? new TaskCompletionSource().Task : Task.CompletedTask;
        }

        // The stream ignores its token: only the writer can notice the cancellation, and only between two writes.
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            WriteCalls++;
            if (WriteCalls == 2)
            {
                source.Cancel();
            }

            return ValueTask.CompletedTask;
        }
    }

    // Blocks in a write (BlockWrite) or in the flush until the token it was given is cancelled; the other call completes.
    private sealed class BlockingStream : TestStream
    {
        public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public bool BlockWrite { get; init; }

        public int WriteCalls { get; private set; }

        public override async Task FlushAsync(CancellationToken cancellationToken)
        {
            if (!BlockWrite)
            {
                Entered.TrySetResult();
                await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false);
            }
        }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            WriteCalls++;
            if (BlockWrite)
            {
                Entered.TrySetResult();
                await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false);
            }
        }
    }
}

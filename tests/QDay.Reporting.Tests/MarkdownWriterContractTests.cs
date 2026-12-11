// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Text;

using QDay.Core.Model;

using static QDay.Reporting.Tests.CsvTestSupport;
using static QDay.Reporting.Tests.MarkdownTestSupport;

namespace QDay.Reporting.Tests;

public class MarkdownWriterContractTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task The_bytes_are_utf8_without_a_byte_order_mark_with_lf_lines_and_one_lf_at_the_end()
    {
        var bytes = await WriteMarkdownBytesAsync(FixedReport());

        Assert.False(bytes.AsSpan().StartsWith(Encoding.UTF8.GetPreamble()));
        Assert.DoesNotContain((byte)'\r', bytes);
        Assert.Equal((byte)'\n', bytes[^1]);
        Assert.NotEqual((byte)'\n', bytes[^2]);
        Assert.StartsWith("# QDay report\n\n", new UTF8Encoding(false, true).GetString(bytes), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Non_ascii_text_round_trips_as_utf8()
    {
        const string Name = "Z\u00FCrich \u65E5\u672C\u8A9E \uD83D\uDE00";
        var result = Result([Asset("a", Name)], [Finding("a")]);

        var bytes = await WriteMarkdownBytesAsync(Report(result));

        Assert.Contains("### 1. `" + Name + "`\n", new UTF8Encoding(false, true).GetString(bytes), StringComparison.Ordinal);
        Assert.True(bytes.AsSpan().IndexOf(Encoding.UTF8.GetBytes(Name)) >= 0);
    }

    [Fact]
    public async Task The_same_report_written_twice_gives_the_same_bytes()
    {
        var first = await WriteMarkdownBytesAsync(FixedReport());
        var second = await WriteMarkdownBytesAsync(FixedReport());

        Assert.Equal(first, second);
    }

    [Theory]
    [InlineData("tr-TR")]
    [InlineData("de-DE")]
    [InlineData("ar-SA")]
    public async Task The_bytes_do_not_change_under_another_culture(string name)
    {
        var report = FixedReport();
        var expected = await WriteMarkdownBytesAsync(report);

        byte[] actual;
        using (Culture(name))
        {
            actual = await WriteMarkdownBytesAsync(report);
        }

        Assert.Equal(expected, actual);
    }

    [Fact]
    public async Task Numbers_and_enums_outside_the_enum_do_not_use_the_sign_of_the_culture()
    {
        // A value outside the enum in every enum-typed field that the Markdown writer writes: priority, role, quantum safety, exposure,
        // remediability, skip reason (of a skipped resource and of an unresolved target) and scope status.
        var finding = Finding("a", score: -5) with
        {
            Priority = (FindingPriority)(-1),
            Algorithm = Finding("a").Algorithm with { Role = (AlgorithmRole)(-2) },
            Safety = (QDay.Core.Algorithms.QuantumSafety)(-3),
            Exposure = (ExposureType)(-4),
            Remediability = (Remediability)(-5),
            Factors = [new ScoreFactor { Name = "f", Points = -3, Reason = "r" }],
        };
        var result = Result([Asset("a")], [finding], [Skipped() with { Reason = (SkipReason)(-6) }], [Unresolved() with { Reason = (SkipReason)(-7) }]) with
        {
            Scopes = [Outcome() with { Status = (ScopeStatus)(-8) }],
        };
        var report = Report(result);
        var expected = await WriteMarkdownBytesAsync(report);

        var culture = (CultureInfo)CultureInfo.GetCultureInfo("sv-SE").Clone();
        culture.NumberFormat.NegativeSign = "\u2212";
        byte[] actual;
        using (new CultureScope(culture))
        {
            actual = await WriteMarkdownBytesAsync(report);
        }

        Assert.Equal(expected, actual);
        var text = Encoding.UTF8.GetString(actual);
        Assert.Contains("| 1 | -1 | -5 | `cert` |", text, StringComparison.Ordinal);
        Assert.Contains("| -3 | `f` | `r` |", text, StringComparison.Ordinal);
        Assert.Contains("- Algorithm: `RSA-2048`, used as -2; -3\n", text, StringComparison.Ordinal);
        Assert.Contains("- Exposure: -4. Who can fix it: -5.\n", text, StringComparison.Ordinal);
        Assert.Contains("| `RSA-2048` | -4 | `", text, StringComparison.Ordinal);
        Assert.Contains("| -6 | `AuthorizationFailed` |", text, StringComparison.Ordinal);
        Assert.Contains("| -7 | `SubscriptionNotFound` |", text, StringComparison.Ordinal);
        Assert.Contains("| `azure.keyvault` | -8 |", text, StringComparison.Ordinal);
        Assert.DoesNotContain("\u2212", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_stream_is_flushed_exactly_once_and_left_open_and_never_sought()
    {
        var stream = new RecordingStream();

        await new MarkdownReportWriter().WriteAsync(LargeMarkdownReport(3000), stream, Ct);

        Assert.Equal(1, stream.FlushCalls);
        Assert.Equal(1, stream.FlushesAfterLastWrite);
        Assert.False(stream.Disposed);
        Assert.False(stream.SeekAttempted);
    }

    [Fact]
    public async Task No_single_write_to_the_stream_is_larger_than_64_kb()
    {
        var stream = new RecordingStream();

        await new MarkdownReportWriter().WriteAsync(LargeMarkdownReport(20_000), stream, Ct);

        Assert.True(stream.WriteCalls > 1);
        Assert.InRange(stream.MaxWriteLength, 1, 64 * 1024);
    }

    [Fact]
    public async Task A_cancellation_inside_the_last_write_may_come_too_late_and_the_call_then_completes_with_the_whole_report()
    {
        var (stream, expected, thrown) = await WriteWithCancellationInTheLastWriteAsync(new MarkdownReportWriter(), LargeMarkdownReport(3000));

        // The stream ignores the token, so only the writer could notice the cancellation, and after the last write it has nothing left to
        // write: the call succeeds, the report is complete and the stream was flushed once, after the last write.
        Assert.Null(thrown);
        Assert.True(stream.WriteCalls > 1);
        Assert.Equal(expected, stream.Bytes);
        Assert.Equal(1, stream.FlushCalls);
        Assert.Equal(1, stream.FlushesAfterLastWrite);
    }

    [Fact]
    public async Task A_cancellation_in_the_middle_ends_the_call_and_nothing_more_is_written_or_flushed()
    {
        using var cts = new CancellationTokenSource();
        var stream = new CancelOnSecondWriteStream(cts);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => new MarkdownReportWriter().WriteAsync(LargeMarkdownReport(5000), stream, cts.Token));

        Assert.Equal(2, stream.WriteCalls);
        Assert.Equal(0, stream.FlushCalls);
    }

    [Fact]
    public async Task A_flush_that_never_completes_does_not_hold_up_a_call_cancelled_in_the_middle()
    {
        using var cts = new CancellationTokenSource();
        var stream = new CancelOnSecondWriteStream(cts) { FlushNeverCompletes = true };

        // The ten seconds are only a net that turns a hang (a flush made after the cancellation) into a failure.
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => new MarkdownReportWriter().WriteAsync(LargeMarkdownReport(5000), stream, cts.Token).WaitAsync(TimeSpan.FromSeconds(10), Ct));

        Assert.Equal(0, stream.FlushCalls);
    }

    [Fact]
    public async Task The_token_reaches_the_stream_write_of_the_final_flush()
    {
        using var cts = new CancellationTokenSource();
        var stream = new BlockingWriteStream();

        // A small report is held in the buffer of the writer, so the only write to the stream is the one of the final flush.
        var task = new MarkdownReportWriter().WriteAsync(Report(Result()), stream, cts.Token);
        await stream.Entered.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task.WaitAsync(TimeSpan.FromSeconds(10), Ct));
    }

    [Fact]
    public async Task The_token_reaches_the_stream_write()
    {
        using var cts = new CancellationTokenSource();
        var stream = new BlockingWriteStream();

        var task = new MarkdownReportWriter().WriteAsync(LargeMarkdownReport(5000), stream, cts.Token);
        await stream.Entered.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task.WaitAsync(TimeSpan.FromSeconds(10), Ct));
    }

    [Fact]
    public async Task The_first_error_wins_when_every_write_and_flush_throws_a_new_exception()
    {
        var stream = new ThrowingStream();

        var thrown = await Assert.ThrowsAnyAsync<Exception>(() => new MarkdownReportWriter().WriteAsync(LargeMarkdownReport(5000), stream, Ct));

        Assert.Same(stream.Thrown[0], thrown);
        Assert.Single(stream.Thrown);
    }

    [Fact]
    public async Task The_first_error_wins_in_a_small_report_too()
    {
        var stream = new ThrowingStream();

        var thrown = await Assert.ThrowsAnyAsync<Exception>(() => new MarkdownReportWriter().WriteAsync(Report(Result()), stream, Ct));

        Assert.Same(stream.Thrown[0], thrown);
    }

    [Fact]
    public void A_null_report_and_a_null_stream_throw_at_the_call()
    {
        using var stream = new MemoryStream();

        Assert.Equal("report", Assert.Throws<ArgumentNullException>(() => { _ = new MarkdownReportWriter().WriteAsync(null!, stream, Ct); }).ParamName);
        Assert.Equal("output", Assert.Throws<ArgumentNullException>(() => { _ = new MarkdownReportWriter().WriteAsync(Report(Result()), null!, Ct); }).ParamName);
    }

    [Fact]
    public void Find_gives_the_markdown_writer_for_md_in_any_case_and_all_is_cyclonedx_then_sarif_then_markdown_then_html_then_csv()
    {
        Assert.IsType<MarkdownReportWriter>(ReportWriters.Find("md"));
        Assert.IsType<MarkdownReportWriter>(ReportWriters.Find("MD"));
        using (Culture("tr-TR"))
        {
            Assert.IsType<MarkdownReportWriter>(ReportWriters.Find("Md"));
        }

        Assert.Collection(ReportWriters.All, w => Assert.IsType<CycloneDxReportWriter>(w), w => Assert.IsType<SarifReportWriter>(w), w => Assert.IsType<MarkdownReportWriter>(w), w => Assert.IsType<HtmlReportWriter>(w), w => Assert.IsType<CsvReportWriter>(w));
        Assert.Same(ReportWriters.All[2], ReportWriters.Find("md"));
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

    private sealed class BlockingWriteStream : TestStream
    {
        public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Entered.TrySetResult();
            await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false);
        }
    }
}

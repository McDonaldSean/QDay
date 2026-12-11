// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Text;

using QDay.Core.Model;

using static QDay.Reporting.Tests.CsvTestSupport;

namespace QDay.Reporting.Tests;

public class WriterContractTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static ScanReport LargeReport(int count = 5000) =>
        Report(Result(findings: [.. Enumerable.Range(0, count).Select(i => Finding("a" + i))]));

    [Fact]
    public void A_null_report_throws_at_the_call()
    {
        using var stream = new MemoryStream();

        var exception = Assert.Throws<ArgumentNullException>(() => { _ = new CsvReportWriter().WriteAsync(null!, stream, Ct); });

        Assert.Equal("report", exception.ParamName);
    }

    [Fact]
    public void A_null_stream_throws_at_the_call()
    {
        var exception = Assert.Throws<ArgumentNullException>(() => { _ = new CsvReportWriter().WriteAsync(Report(Result()), null!, Ct); });

        Assert.Equal("output", exception.ParamName);
    }

    [Fact]
    public void A_null_stream_with_a_cancelled_token_is_still_an_argument_error()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var exception = Assert.Throws<ArgumentNullException>(() => { _ = new CsvReportWriter().WriteAsync(Report(Result()), null!, cts.Token); });

        Assert.Equal("output", exception.ParamName);
    }

    [Fact]
    public void A_stream_that_cannot_be_written_to_throws_at_the_call()
    {
        using var stream = new MemoryStream([], writable: false);

        var exception = Assert.Throws<ArgumentException>(() => { _ = new CsvReportWriter().WriteAsync(Report(Result()), stream, Ct); });

        Assert.Equal("output", exception.ParamName);
    }

    [Fact]
    public void An_already_cancelled_token_gives_a_cancelled_task_and_the_stream_is_not_touched()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var stream = new RecordingStream();

        var task = new CsvReportWriter().WriteAsync(Report(Result(findings: [Finding("a")])), stream, cts.Token);

        Assert.True(task.IsCanceled);
        Assert.Equal(0, stream.WriteCalls);
        Assert.Equal(0, stream.FlushCalls);
    }

    [Fact]
    public void An_already_cancelled_token_never_reaches_the_writer_implementation()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var writer = new ProbeWriter();

        var task = writer.WriteAsync(Report(Result()), new MemoryStream(), cts.Token);

        Assert.True(task.IsCanceled);
        Assert.Equal(0, writer.CoreCalls);
    }

    [Fact]
    public void The_writer_implementation_gets_the_arguments_and_its_task_is_returned_as_is()
    {
        var writer = new ProbeWriter();
        var report = Report(Result());
        using var stream = new MemoryStream();
        using var cts = new CancellationTokenSource();

        var task = writer.WriteAsync(report, stream, cts.Token);

        Assert.Same(writer.Returned, task);
        Assert.Equal(1, writer.CoreCalls);
        Assert.Same(report, writer.Report);
        Assert.Same(stream, writer.Output);
        Assert.Equal(cts.Token, writer.Token);
    }

    [Fact]
    public async Task The_stream_is_flushed_exactly_once_on_success()
    {
        var stream = new RecordingStream();

        await new CsvReportWriter().WriteAsync(LargeReport(), stream, Ct);

        Assert.Equal(1, stream.FlushCalls);
        Assert.False(stream.Disposed);
    }

    [Fact]
    public async Task The_first_error_wins_when_every_write_and_flush_throws_a_new_exception()
    {
        var stream = new ThrowingStream();

        var thrown = await Assert.ThrowsAnyAsync<Exception>(() => new CsvReportWriter().WriteAsync(Report(Result(findings: [Finding("a")])), stream, Ct));

        Assert.Same(stream.Thrown[0], thrown);
    }

    [Fact]
    public async Task The_first_error_wins_in_a_large_report_too()
    {
        var stream = new ThrowingStream();

        var thrown = await Assert.ThrowsAnyAsync<Exception>(() => new CsvReportWriter().WriteAsync(LargeReport(), stream, Ct));

        Assert.Same(stream.Thrown[0], thrown);
        Assert.Single(stream.Thrown);
    }

    [Fact]
    public async Task After_a_cancellation_in_the_middle_nothing_more_is_written_or_flushed()
    {
        using var cts = new CancellationTokenSource();
        var stream = new CancelOnSecondWriteStream(cts);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => new CsvReportWriter().WriteAsync(LargeReport(), stream, cts.Token));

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
            () => new CsvReportWriter().WriteAsync(LargeReport(), stream, cts.Token).WaitAsync(TimeSpan.FromSeconds(10), Ct));

        Assert.Equal(0, stream.FlushCalls);
    }

    [Fact]
    public async Task The_token_reaches_the_stream_write_of_a_row()
    {
        using var cts = new CancellationTokenSource();
        var stream = new BlockingWriteStream();

        var task = new CsvReportWriter().WriteAsync(LargeReport(), stream, cts.Token);
        await stream.Entered.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task.WaitAsync(TimeSpan.FromSeconds(10), Ct));
    }

    [Fact]
    public async Task The_token_reaches_the_stream_write_of_the_final_flush()
    {
        using var cts = new CancellationTokenSource();
        var stream = new BlockingWriteStream();

        var task = new CsvReportWriter().WriteAsync(Report(Result()), stream, cts.Token);
        await stream.Entered.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task.WaitAsync(TimeSpan.FromSeconds(10), Ct));
    }

    [Fact]
    public async Task Enums_outside_the_enum_do_not_use_the_sign_of_the_culture()
    {
        var finding = Finding("a", score: -5) with { Priority = (FindingPriority)(-1) };
        var result = Result(findings: [finding]);
        var expected = await WriteBytesAsync(result);

        var culture = (CultureInfo)CultureInfo.GetCultureInfo("sv-SE").Clone();
        culture.NumberFormat.NegativeSign = "\u2212";
        byte[] actual;
        using (new CultureScope(culture))
        {
            actual = await WriteBytesAsync(result);
        }

        Assert.Equal(expected, actual);
        var row = Parse(Encoding.UTF8.GetString(actual))[1];
        Assert.Equal("'-5", row[2]);
        Assert.Equal("'-1", row[1]);
    }

    [Fact]
    public async Task Soft_hyphens_around_a_quote_are_the_same_under_tr_TR_and_read_back_unchanged()
    {
        const string Value = "a\u00AD\"\u00ADb";
        var result = Result(skipped: [Skipped(Value)]);
        var expected = await WriteBytesAsync(result);
        byte[] actual;
        using (Culture("tr-TR"))
        {
            actual = await WriteBytesAsync(result);
        }

        Assert.Equal(expected, actual);
        Assert.Equal(Value, Parse(Encoding.UTF8.GetString(actual))[1][14]);
    }

    [Fact]
    public async Task A_cancellation_inside_the_last_write_may_come_too_late_and_the_call_then_completes_with_the_whole_report()
    {
        var (stream, expected, thrown) = await WriteWithCancellationInTheLastWriteAsync(new CsvReportWriter(), LargeReport(5000));

        // The stream ignores the token, so only the writer could notice the cancellation, and after the last write it has nothing left to
        // write: the call succeeds, the report is complete and the stream was flushed once, after the last write.
        Assert.Null(thrown);
        Assert.True(stream.WriteCalls > 1);
        Assert.Equal(expected, stream.Bytes);
        Assert.Equal(1, stream.FlushCalls);
        Assert.Equal(1, stream.FlushesAfterLastWrite);
    }

    [Fact]
    public async Task No_single_write_to_the_stream_is_larger_than_64_kb()
    {
        var stream = new RecordingStream();

        await new CsvReportWriter().WriteAsync(LargeReport(20_000), stream, Ct);

        Assert.True(stream.WriteCalls > 1);
        Assert.InRange(stream.MaxWriteLength, 1, 64 * 1024);
    }

    [Fact]
    public void All_is_not_an_array_and_cannot_be_changed_through_a_list()
    {
        Assert.False(ReportWriters.All is Array);
        var list = ReportWriters.All as IList<ReportWriter>;
        Assert.True(list is null || list.IsReadOnly);
        if (list is not null)
        {
            Assert.Throws<NotSupportedException>(() => list[0] = new CsvReportWriter());
        }
    }

    private sealed class ProbeWriter : ReportWriter
    {
        public override string Format => "probe";

        public override string DefaultFileName => "probe.txt";

        public int CoreCalls { get; private set; }

        public ScanReport? Report { get; private set; }

        public Stream? Output { get; private set; }

        public CancellationToken Token { get; private set; }

        public Task Returned { get; } = new TaskCompletionSource().Task;

        protected override Task WriteCoreAsync(ScanReport report, Stream output, CancellationToken cancellationToken)
        {
            CoreCalls++;
            Report = report;
            Output = output;
            Token = cancellationToken;
            return Returned;
        }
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

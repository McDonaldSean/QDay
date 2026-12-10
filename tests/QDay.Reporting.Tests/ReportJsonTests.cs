// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Text;
using System.Text.Json;

using static QDay.Reporting.Tests.CsvTestSupport;
using static QDay.Reporting.Tests.JsonTestSupport;

namespace QDay.Reporting.Tests;

public class ReportJsonTests
{
    [Fact]
    public async Task Draining_keeps_the_json_intact_across_many_drains()
    {
        var stream = new RecordingStream();
        using (var json = new ReportJson(stream))
        {
            json.Writer.WriteStartObject();
            json.Writer.WriteStartArray("items");
            for (var i = 0; i < 10_000; i++)
            {
                json.Writer.WriteStartObject();
                json.Writer.WriteNumber("index", i);
                json.Writer.WriteString("text", "item " + i);
                json.Writer.WriteEndObject();
                await json.DrainIfNeededAsync(Ct);
            }

            json.Writer.WriteEndArray();
            json.Writer.WriteEndObject();
            await json.CompleteAsync(Ct);
        }

        Assert.True(stream.WriteCalls > 10, "writes: " + stream.WriteCalls);
        Assert.InRange(stream.MaxWriteLength, 1, ReportJson.MaxWriteBytes);
        using var document = JsonDocument.Parse(stream.Bytes);
        var items = document.RootElement.GetProperty("items");
        Assert.Equal(10_000, items.GetArrayLength());
        for (var i = 0; i < 10_000; i++)
        {
            Assert.Equal(i, items[i].GetProperty("index").GetInt32());
            Assert.Equal("item " + i, items[i].GetProperty("text").GetString());
        }
    }

    [Fact]
    public async Task Nothing_reaches_the_stream_before_the_buffer_holds_the_drain_size()
    {
        var stream = new RecordingStream();
        using var json = new ReportJson(stream);
        json.Writer.WriteStartArray();
        json.Writer.WriteStringValue(new string('a', ReportJson.DrainBytes - 100));

        await json.DrainIfNeededAsync(Ct);

        Assert.Equal(0, stream.WriteCalls);

        json.Writer.WriteStringValue(new string('b', 200));
        await json.DrainIfNeededAsync(Ct);

        Assert.Equal(1, stream.WriteCalls);
        Assert.Equal(0, stream.FlushCalls);
    }

    [Fact]
    public async Task A_large_buffer_is_written_in_pieces_of_at_most_the_maximum()
    {
        var stream = new RecordingStream();
        using var json = new ReportJson(stream);
        json.Writer.WriteStartArray();
        json.Writer.WriteStringValue(new string('a', 5 * ReportJson.MaxWriteBytes));

        await json.DrainIfNeededAsync(Ct);

        Assert.True(stream.WriteCalls >= 5, "writes: " + stream.WriteCalls);
        Assert.InRange(stream.MaxWriteLength, 1, ReportJson.MaxWriteBytes);
        Assert.True(stream.Bytes.Length > 5 * ReportJson.MaxWriteBytes);
    }

    [Fact]
    public async Task Draining_checks_the_token_whether_or_not_it_writes()
    {
        var stream = new RecordingStream();
        using var json = new ReportJson(stream);
        using var cts = new CancellationTokenSource();
        json.Writer.WriteStartArray();
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await json.DrainIfNeededAsync(cts.Token));

        Assert.Equal(0, stream.WriteCalls);
    }

    [Fact]
    public async Task A_drain_of_several_megabytes_stops_at_the_write_in_which_a_stream_that_ignores_the_token_cancelled()
    {
        using var cts = new CancellationTokenSource();
        var stream = new CancelOnWriteStream(cts, cancelOnWrite: 3);
        using var json = new ReportJson(stream);
        json.Writer.WriteStartArray();
        json.Writer.WriteStringValue(new string('a', 5_000_000));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await json.DrainIfNeededAsync(cts.Token));

        Assert.Equal(3, stream.WriteCalls);
        Assert.Equal(0, stream.FlushCalls);
    }

    [Fact]
    public async Task Completing_stops_at_the_write_in_which_a_stream_that_ignores_the_token_cancelled()
    {
        using var cts = new CancellationTokenSource();
        var stream = new CancelOnWriteStream(cts, cancelOnWrite: 3);
        using var json = new ReportJson(stream);
        json.Writer.WriteStartArray();
        json.Writer.WriteStringValue(new string('a', 5_000_000));
        json.Writer.WriteEndArray();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await json.CompleteAsync(cts.Token));

        Assert.Equal(3, stream.WriteCalls);
        Assert.Equal(0, stream.FlushCalls);
    }

    [Fact]
    public async Task Completing_does_not_flush_when_a_stream_that_ignores_the_token_cancelled_in_the_last_write()
    {
        using var cts = new CancellationTokenSource();
        var stream = new CancelOnWriteStream(cts, cancelOnWrite: 3);
        using var json = new ReportJson(stream);
        json.Writer.WriteStartArray();

        // Two whole pieces and a few bytes: the line feed and the brackets make the third write the last one.
        json.Writer.WriteStringValue(new string('a', 2 * ReportJson.MaxWriteBytes));
        json.Writer.WriteEndArray();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await json.CompleteAsync(cts.Token));

        Assert.Equal(3, stream.WriteCalls);
        Assert.Equal(0, stream.FlushCalls);
    }

    [Fact]
    public async Task Completing_with_a_token_that_is_already_cancelled_writes_and_flushes_nothing()
    {
        var stream = new RecordingStream();
        using var json = new ReportJson(stream);
        using var cts = new CancellationTokenSource();
        json.Writer.WriteStartObject();
        json.Writer.WriteEndObject();
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await json.CompleteAsync(cts.Token));

        Assert.Equal(0, stream.WriteCalls);
        Assert.Equal(0, stream.FlushCalls);
    }

    [Fact]
    public async Task Completing_appends_one_line_feed_and_flushes_once()
    {
        var stream = new RecordingStream();
        using var json = new ReportJson(stream);
        json.Writer.WriteStartObject();
        json.Writer.WriteEndObject();

        await json.CompleteAsync(Ct);

        Assert.Equal("{}\n", Encoding.ASCII.GetString(stream.Bytes));
        Assert.Equal(1, stream.FlushCalls);
        Assert.Equal(1, stream.FlushesAfterLastWrite);
        Assert.False(stream.Disposed);
        Assert.False(stream.SeekAttempted);
    }

    [Fact]
    public async Task Completing_passes_the_token_to_the_flush()
    {
        var stream = new BlockingStream(blockFlush: true);
        using var json = new ReportJson(stream);
        using var cts = new CancellationTokenSource();
        json.Writer.WriteStartObject();
        json.Writer.WriteEndObject();

        var task = json.CompleteAsync(cts.Token).AsTask();
        await stream.Entered.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task.WaitAsync(TimeSpan.FromSeconds(10), Ct));
    }

    [Fact]
    public async Task Disposing_after_a_failed_write_does_not_touch_the_stream()
    {
        var stream = new ThrowingStream();
        var json = new ReportJson(stream);
        json.Writer.WriteStartArray();
        json.Writer.WriteStringValue(new string('a', 2 * ReportJson.DrainBytes));

        await Assert.ThrowsAsync<InvalidOperationException>(async () => await json.DrainIfNeededAsync(Ct));
        var thrown = stream.Thrown.Count;
        json.Dispose();

        Assert.Equal(1, thrown);
        Assert.Equal(thrown, stream.Thrown.Count);
    }

    [Fact]
    public void Disposing_a_writer_that_holds_unwritten_json_does_not_write_it()
    {
        var stream = new RecordingStream();
        var json = new ReportJson(stream);
        json.Writer.WriteStartArray();
        json.Writer.WriteStringValue("pending");

        json.Dispose();

        Assert.Equal(0, stream.WriteCalls);
        Assert.Equal(0, stream.FlushCalls);
        Assert.False(stream.Disposed);
    }

    [Fact]
    public async Task The_encoder_escapes_everything_outside_ascii_and_the_characters_a_page_could_misread()
    {
        var stream = new RecordingStream();
        using (var json = new ReportJson(stream))
        {
            json.Writer.WriteStartObject();
            json.Writer.WriteString("a", "<&>'\"+ \u00E9 \u202E \u2028 \uD83D\uDE00 \uD800 x\uDC00");
            json.Writer.WriteEndObject();
            await json.CompleteAsync(Ct);
        }

        var text = Encoding.ASCII.GetString(stream.Bytes);

        Assert.Equal(
            "{\n  \"a\": \"\\u003C\\u0026\\u003E\\u0027\\u0022\\u002B \\u00E9 \\u202E \\u2028 \\uD83D\\uDE00 \\uFFFD x\\uFFFD\"\n}\n",
            text);
        using var document = JsonDocument.Parse(stream.Bytes);
        Assert.Equal("<&>'\"+ \u00E9 \u202E \u2028 \uD83D\uDE00 \uFFFD x\uFFFD", document.RootElement.GetProperty("a").GetString());
    }

    [Fact]
    public async Task The_document_has_two_space_indentation_line_feeds_and_no_byte_order_mark()
    {
        var stream = new RecordingStream();
        using (var json = new ReportJson(stream))
        {
            json.Writer.WriteStartObject();
            json.Writer.WriteStartArray("a");
            json.Writer.WriteNumberValue(1);
            json.Writer.WriteEndArray();
            json.Writer.WriteEndObject();
            await json.CompleteAsync(Ct);
        }

        Assert.Equal("{\n  \"a\": [\n    1\n  ]\n}\n", Encoding.ASCII.GetString(stream.Bytes));
    }

    [Fact]
    public void An_invalid_document_is_refused_by_the_writer()
    {
        var stream = new RecordingStream();
        using var json = new ReportJson(stream);
        json.Writer.WriteStartObject();

        Assert.Throws<InvalidOperationException>(() => json.Writer.WriteStringValue("no property name"));
    }
}

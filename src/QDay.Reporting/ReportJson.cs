// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Text.Json;

namespace QDay.Reporting;

/// <summary>
/// Owns how JSON reaches the stream, so that every JSON writer holds the contract of <see cref="ReportWriter.WriteAsync"/> in the same
/// way. The JSON goes into a buffer in memory, never into the stream. The buffer is written out in pieces after each element of a long
/// array and once more at the end, and the stream is flushed exactly once, by <see cref="CompleteAsync"/>, with the token.
/// </summary>
/// <remarks>
/// The token is looked at between two elements, before every write to the stream and before the flush. So after a cancellation nothing
/// more reaches the stream, also when the stream itself ignores the token it is given.
/// <para>
/// The default encoder of the JSON writer escapes every character outside ASCII and <c>&lt;</c>, <c>&gt;</c>, <c>&amp;</c>,
/// <c>'</c>, <c>"</c> and <c>+</c> as <c>\uXXXX</c>. The file is pure ASCII, so no invisible or bidirectional character can hide in
/// its text, and a parser gives the original value back. An unpaired surrogate is written as <c>\uFFFD</c>. No property name may
/// come from data.
/// </para>
/// </remarks>
internal sealed class ReportJson : IDisposable
{
    /// <summary>
    /// When the JSON writer and the buffer together hold this many bytes at the end of an element, the buffer is written out. One element
    /// (a result with its property bags, a component) is never split, so the memory that is needed is that of the largest element, not of
    /// the report.
    /// </summary>
    internal const int DrainBytes = 16 * 1024;

    /// <summary>No single write to the stream is larger than this.</summary>
    internal const int MaxWriteBytes = 32 * 1024;

    private readonly Stream _output;
    private readonly ArrayBufferWriter<byte> _buffer = new(DrainBytes * 2);

    /// <summary>Creates the JSON writer over a stream. The stream is not touched until the first drain and is never disposed or sought.</summary>
    /// <param name="output">The stream to write to.</param>
    internal ReportJson(Stream output)
    {
        _output = output;
        Writer = new Utf8JsonWriter(_buffer, new JsonWriterOptions { Indented = true, NewLine = "\n", SkipValidation = false });
    }

    /// <summary>Gets the JSON writer. It writes into the buffer of this object.</summary>
    internal Utf8JsonWriter Writer { get; }

    /// <summary>
    /// Call after each element of a long array. It throws when the token is cancelled, whether or not it writes; when the JSON writer
    /// and the buffer hold at least <see cref="DrainBytes"/>, it writes them to the stream in pieces of at most <see cref="MaxWriteBytes"/>.
    /// </summary>
    /// <param name="cancellationToken">A token that stops the write; it reaches every write to the stream.</param>
    internal async ValueTask DrainIfNeededAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (Writer.BytesPending + _buffer.WrittenCount < DrainBytes)
        {
            return;
        }

        Writer.Flush();
        await DrainAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Call once, after the root object was closed. It appends one line feed, writes everything that is left to the stream in pieces of
    /// at most <see cref="MaxWriteBytes"/> and flushes the stream exactly once, with the token. It throws when the token is cancelled
    /// before a write and before the flush. Nothing else ever flushes the stream.
    /// </summary>
    /// <param name="cancellationToken">A token that stops the write; it reaches every write and the flush.</param>
    internal async ValueTask CompleteAsync(CancellationToken cancellationToken)
    {
        Writer.Flush();
        _buffer.GetSpan(1)[0] = (byte)'\n';
        _buffer.Advance(1);
        await DrainAsync(cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        await _output.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Disposes the JSON writer. That touches only the buffer in memory and never the stream: it does not flush, so after a failure or a
    /// cancellation nothing more reaches the stream.
    /// </summary>
    public void Dispose() => Writer.Dispose();

    private async ValueTask DrainAsync(CancellationToken cancellationToken)
    {
        var rest = _buffer.WrittenMemory;
        while (!rest.IsEmpty)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var piece = Math.Min(rest.Length, MaxWriteBytes);
            await _output.WriteAsync(rest[..piece], cancellationToken).ConfigureAwait(false);
            rest = rest[piece..];
        }

        _buffer.ResetWrittenCount();
    }
}

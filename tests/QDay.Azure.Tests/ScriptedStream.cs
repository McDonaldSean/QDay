// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

namespace QDay.Azure.Tests;

/// <summary>
/// An in-memory duplex stream for a test: it reads what a script holds, in chunks of at most <c>chunk</c> bytes, and keeps what is written to it. It is not a server and it answers nothing
/// by itself. When the script is used up it reports the end of the stream, or, with <c>hang</c>, waits until the read is cancelled.
/// </summary>
internal sealed class ScriptedStream(byte[] script, int chunk = int.MaxValue, bool hang = false) : Stream
{
    private int _position;

    /// <summary>Gets what was written to the stream, one entry for each write.</summary>
    public List<byte[]> Writes { get; } = [];

    /// <summary>Gets how many bytes were read from the script.</summary>
    public int BytesRead => _position;

    /// <summary>Gets a value indicating whether the stream was disposed.</summary>
    public bool IsDisposed { get; private set; }

    /// <summary>Gets a task that completes when a read has started and found nothing to read, for a stream that hangs.</summary>
    public TaskCompletionSource Waiting { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (_position >= script.Length)
        {
            if (hang)
            {
                Waiting.TrySetResult();
                await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false);
            }

            return 0;
        }

        var count = Math.Min(Math.Min(buffer.Length, chunk), script.Length - _position);
        script.AsMemory(_position, count).CopyTo(buffer);
        _position += count;
        return count;
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        Writes.Add(buffer.ToArray());
        return ValueTask.CompletedTask;
    }

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override void Flush()
    {
    }

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        IsDisposed = true;
        base.Dispose(disposing);
    }

    public override ValueTask DisposeAsync()
    {
        IsDisposed = true;
        return base.DisposeAsync();
    }
}

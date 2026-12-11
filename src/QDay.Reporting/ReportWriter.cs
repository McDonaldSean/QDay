// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Reporting;

/// <summary>Writes a <see cref="ScanReport"/> to a stream in one file format.</summary>
public abstract class ReportWriter
{
    /// <summary>Gets the token that names the format on the command line, for example <c>csv</c>.</summary>
    public abstract string Format { get; }

    /// <summary>Gets the file name used when the caller does not choose one, for example <c>qday-report.csv</c>.</summary>
    public abstract string DefaultFileName { get; }

    /// <summary>Writes the report to a stream, flushes it and leaves it open. It never seeks.</summary>
    /// <remarks>
    /// <para>
    /// This method is not an <see langword="async"/> method, so that an argument error is thrown at the call and not hidden in a task
    /// nobody awaits. The checks are made in this order: a null argument, an <paramref name="output"/> that cannot be written to, a
    /// token that is already cancelled (the task is cancelled and the stream is not touched).
    /// </para>
    /// <para>
    /// The contract of every writer: on success the whole report was written, the stream was flushed once and it is left open. When
    /// the task fails or is cancelled, the stream holds an incomplete report that must be thrown away, and nothing more is written to
    /// or flushed on the stream after the failure or the cancellation was noticed. A cancellation that arrives while the last bytes are
    /// being written may be too late to be noticed; the call then succeeds and the report in the stream is complete. Whether it is
    /// noticed depends on the writer.
    /// </para>
    /// </remarks>
    /// <param name="report">The report to write.</param>
    /// <param name="output">The stream to write to.</param>
    /// <param name="cancellationToken">A token that stops the write.</param>
    /// <returns>A task that completes when the report has been written and flushed.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="report"/> or <paramref name="output"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="output"/> cannot be written to.</exception>
    public Task WriteAsync(ScanReport report, Stream output, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(report);
        ArgumentNullException.ThrowIfNull(output);
        if (!output.CanWrite)
        {
            throw new ArgumentException("The stream cannot be written to.", nameof(output));
        }

        if (cancellationToken.IsCancellationRequested)
        {
            return Task.FromCanceled(cancellationToken);
        }

        return WriteCoreAsync(report, output, cancellationToken);
    }

    /// <summary>Writes the report in the format of the writer. The arguments are never null and the token is not yet cancelled.</summary>
    /// <param name="report">The report to write.</param>
    /// <param name="output">The stream to write to. It can be written to.</param>
    /// <param name="cancellationToken">A token that stops the write.</param>
    /// <returns>A task that completes when the report has been written and the stream flushed once.</returns>
    protected abstract Task WriteCoreAsync(ScanReport report, Stream output, CancellationToken cancellationToken);
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Security;

using QDay.Reporting;

namespace QDay.Cli;

/// <summary>Writes the report files of a scan. A report is never left half written where a complete one is expected.</summary>
internal static class ReportFiles
{
    private static readonly System.Buffers.SearchValues<char> WindowsInvalidNameCharacters = System.Buffers.SearchValues.Create(":*?\"<>");

    /// <summary>The outcome of writing the report files.</summary>
    /// <param name="Paths">The full paths of the files that were written, in the order of the writers.</param>
    /// <param name="FailedPath">The path that could not be written, or <see langword="null"/> when every file was written.</param>
    /// <param name="FailureMessage">Why <paramref name="FailedPath"/> could not be written.</param>
    public sealed record Outcome(IReadOnlyList<string> Paths, string? FailedPath, string? FailureMessage);

    /// <summary>Checks the value of <c>--out</c> without touching the file system: it is not empty or white space, holds no NUL and no character that a path cannot hold, and has a full path.</summary>
    /// <param name="value">The value.</param>
    /// <param name="currentDirectory">The directory a relative value is resolved against.</param>
    /// <returns>The message when the value is not valid, otherwise <see langword="null"/>.</returns>
    public static string? CheckDirectory(string value, string currentDirectory)
    {
        ArgumentNullException.ThrowIfNull(value);
        ArgumentNullException.ThrowIfNull(currentDirectory);

        if (string.IsNullOrWhiteSpace(value))
        {
            return "the directory is empty.";
        }

        if (value.Contains('\0', StringComparison.Ordinal) || value.IndexOfAny(Path.GetInvalidPathChars()) >= 0)
        {
            return "the directory holds a character that a path cannot hold.";
        }

        // The characters that a path cannot hold are not the same on every system: Path.GetInvalidPathChars() lacks the ones that only a Windows file system refuses.
        if (OperatingSystem.IsWindows() && HasWindowsOnlyInvalidCharacter(value))
        {
            return "the directory holds a character that a path cannot hold.";
        }

        if (OperatingSystem.IsWindows() && HasDeviceNameSegment(value))
        {
            return "the directory holds a name that Windows reserves for a device.";
        }

        try
        {
            _ = Path.GetFullPath(value, currentDirectory);
            return null;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or SecurityException or PathTooLongException)
        {
            return "the directory is not a valid path.";
        }
    }

    // On Windows a colon is only valid as the drive of the path (C:) and the characters * ? " < > are never valid in a name.
    private static bool HasWindowsOnlyInvalidCharacter(string value) => WithoutPrefixAndDrive(value).IndexOfAny(WindowsInvalidNameCharacters) >= 0;

    // A name that Windows reserves for a device is one in any segment, with or without an extension (CON, con.txt) and with trailing spaces (nul ).
    private static bool HasDeviceNameSegment(string value)
    {
        var rest = WithoutPrefixAndDrive(value);
        while (!rest.IsEmpty)
        {
            var end = rest.IndexOfAny('\\', '/');
            var segment = end < 0 ? rest : rest[..end];
            rest = end < 0 ? default : rest[(end + 1)..];

            var dot = segment.IndexOf('.');
            var name = (dot < 0 ? segment : segment[..dot]).TrimEnd(' ');
            if (IsDeviceName(name))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsDeviceName(ReadOnlySpan<char> name)
    {
        if (name.Equals("CON", StringComparison.OrdinalIgnoreCase)
            || name.Equals("PRN", StringComparison.OrdinalIgnoreCase)
            || name.Equals("AUX", StringComparison.OrdinalIgnoreCase)
            || name.Equals("NUL", StringComparison.OrdinalIgnoreCase)
            || name.Equals("CONIN$", StringComparison.OrdinalIgnoreCase)
            || name.Equals("CONOUT$", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return name.Length == 4 && char.IsAsciiDigit(name[3]) && (name.StartsWith("COM", StringComparison.OrdinalIgnoreCase) || name.StartsWith("LPT", StringComparison.OrdinalIgnoreCase));
    }

    // A path may start with \\?\ or \\.\ (the device form) and then with a drive (C:).
    private static ReadOnlySpan<char> WithoutPrefixAndDrive(string value)
    {
        var rest = value.AsSpan();
        if (rest.StartsWith(@"\\?\", StringComparison.Ordinal) || rest.StartsWith(@"\\.\", StringComparison.Ordinal))
        {
            rest = rest[4..];
        }

        if (rest.Length >= 2 && char.IsAsciiLetter(rest[0]) && rest[1] == ':')
        {
            rest = rest[2..];
        }

        return rest;
    }

    /// <summary>
    /// Writes one file for each writer into a directory. Each file is first written to a temporary file in the same directory, which is closed and then moved over
    /// the final name; when writing fails or is cancelled the temporary file is deleted and a report with the final name is left as it was.
    /// An <see cref="IOException"/> or <see cref="UnauthorizedAccessException"/> stops the writing and is returned in the outcome. So does an <see cref="ArgumentException"/>,
    /// <see cref="NotSupportedException"/> or <see cref="SecurityException"/> from creating the directory, creating the temporary file or moving it (a path that the file system refuses
    /// in another way than with an I/O error); the same exceptions from a writer are not hidden. Any other exception, and a cancellation, is thrown.
    /// </summary>
    /// <param name="writers">The writers, in the order the files are written.</param>
    /// <param name="report">The report to write.</param>
    /// <param name="directory">The directory; it is created when it does not exist.</param>
    /// <param name="cancellationToken">Cancels the writing.</param>
    /// <returns>The outcome.</returns>
    public static async Task<Outcome> WriteAsync(IReadOnlyList<ReportWriter> writers, ScanReport report, string directory, CancellationToken cancellationToken)
    {
        var written = new List<string>();
        var current = directory;
        try
        {
            FileOperation(() => Directory.CreateDirectory(directory));
            foreach (var writer in writers)
            {
                current = FileOperation(() => Path.GetFullPath(Path.Combine(directory, writer.DefaultFileName)));
                await WriteOneAsync(writer, report, current, cancellationToken).ConfigureAwait(false);
                written.Add(current);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new Outcome(written, current, ex.Message);
        }

        return new Outcome(written, null, null);
    }

    private static async Task WriteOneAsync(ReportWriter writer, ScanReport report, string path, CancellationToken cancellationToken)
    {
        var temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        var moved = false;
        try
        {
            var stream = FileOperation(() => new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, useAsync: true));
            await using (stream.ConfigureAwait(false))
            {
                await writer.WriteAsync(report, stream, cancellationToken).ConfigureAwait(false);
            }

            FileOperation(() =>
            {
                File.Move(temporary, path, overwrite: true);
                return true;
            });
            moved = true;
        }
        finally
        {
            if (!moved)
            {
                DeleteQuietly(temporary);
            }
        }
    }

    // A path that the file system refuses is not always an IOException; it is made one here, at the call that was refused, so that nothing a writer throws is taken for it.
    private static T FileOperation<T>(Func<T> operation)
    {
        try
        {
            return operation();
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or SecurityException)
        {
            throw new IOException(ConsoleText.WithoutParameterName(ex.Message), ex);
        }
    }

    private static void DeleteQuietly(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or SecurityException)
        {
            // Nothing more can be done; the original failure is the one that matters.
        }
    }
}

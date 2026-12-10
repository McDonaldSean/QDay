// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Text;

namespace QDay.Reporting;

/// <summary>Helpers shared by the text report writers.</summary>
internal static class ReportText
{
    /// <summary>The size of the character buffer of a text writer. It bounds the size of one write to the stream.</summary>
    internal const int BufferChars = 8192;

    /// <summary>
    /// Creates the writer for UTF-8 text without a byte order mark, with CR LF line ends. The writer leaves the stream open and is never
    /// disposed: disposing flushes the buffered text without a cancellation token, which writes to the stream again after a
    /// cancellation, can wait on a stalled stream and can replace the first exception with a second one. The caller flushes once
    /// with its token, on the success path only.
    /// </summary>
    internal static StreamWriter CreateWriter(Stream output) =>
        new(output, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), BufferChars, leaveOpen: true) { NewLine = "\r\n" };

    /// <summary>
    /// Formats an enum value without the culture: its name when the value is defined, otherwise its number with the invariant culture.
    /// <see cref="Enum.ToString()"/> would format a value outside the enum as a number with the sign of the current culture.
    /// </summary>
    internal static string EnumText<T>(T value)
        where T : struct, Enum =>
        Enum.IsDefined(value)
            ? value.ToString()
            : Convert.ToInt64(value, CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture);
}

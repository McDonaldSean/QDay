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
    /// Tells whether a code point is invisible by default: a reader of a report sees nothing for it, yet a program reads it. A
    /// value from a scan (a name, a subject) could use such code points to hide text, for example the tag characters U+E0020 to
    /// U+E007F, which mirror ASCII, or the variation selectors, which can carry data. The writers for people replace them.
    /// </summary>
    /// <param name="codePoint">The code point, from 0 to 0x10FFFF. A surrogate code point is not hidden by this method.</param>
    /// <returns>
    /// <see langword="true"/> when the category of the code point is Format, LineSeparator or ParagraphSeparator, or when it is one of
    /// the other code points that Unicode lists as ignorable by default.
    /// </returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="codePoint"/> is not from 0 to 0x10FFFF.</exception>
    internal static bool IsHidden(int codePoint)
    {
        if (CharUnicodeInfo.GetUnicodeCategory(codePoint) is UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator)
        {
            return true;
        }

        // The code points of the Unicode property Default_Ignorable_Code_Point that are in another category (Unicode Character
        // Database 18.0.0, DerivedCoreProperties-18.0.0.txt). The ranges are fixed here so that they do not change with the
        // runtime. Ascending order. Part of the ranges is unassigned (U+2065, U+FFF0 to U+FFF8, most of U+E0000 to U+E0FFF), and
        // the category of an unassigned code point is not Format, which is why the ranges are needed.
        return codePoint == 0x034F
            || (codePoint >= 0x115F && codePoint <= 0x1160)
            || (codePoint >= 0x17B4 && codePoint <= 0x17B5)
            || (codePoint >= 0x180B && codePoint <= 0x180F)
            || (codePoint >= 0x2060 && codePoint <= 0x206F)
            || codePoint == 0x3164
            || (codePoint >= 0xFE00 && codePoint <= 0xFE0F)
            || codePoint == 0xFFA0
            || (codePoint >= 0xFFF0 && codePoint <= 0xFFF8)
            || (codePoint >= 0xE0000 && codePoint <= 0xE0FFF);
    }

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

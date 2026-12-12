// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text;

using QDay.Core.Milestones;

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
    /// Makes a value fit for text that people read: every control character becomes a space, every code point that
    /// <see cref="IsHidden"/> names becomes one <c>?</c> (a surrogate pair is one code point) and every surrogate without its partner
    /// becomes <c>?</c>. A valid surrogate pair that is not hidden is kept.
    /// </summary>
    /// <param name="value">The value, or null.</param>
    /// <returns>The empty string for null; the same instance when nothing has to change; otherwise the cleaned text.</returns>
    internal static string Visible(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return value ?? string.Empty;
        }

        StringBuilder? cleaned = null;
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            char? replacement = null;
            var pair = false;
            if (char.IsHighSurrogate(c) && i + 1 < value.Length && char.IsLowSurrogate(value[i + 1]))
            {
                pair = true;
                if (IsHidden(char.ConvertToUtf32(c, value[i + 1])))
                {
                    replacement = '?';
                }
            }
            else if (char.IsSurrogate(c))
            {
                replacement = '?';
            }
            else if (char.IsControl(c))
            {
                replacement = ' ';
            }
            else if (IsHidden(c))
            {
                replacement = '?';
            }

            if (replacement is { } substitute)
            {
                cleaned ??= new StringBuilder(value.Length).Append(value, 0, i);
                cleaned.Append(substitute);
            }
            else if (cleaned is not null)
            {
                cleaned.Append(c);
                if (pair)
                {
                    cleaned.Append(value[i + 1]);
                }
            }

            if (pair)
            {
                i++;
            }
        }

        return cleaned is null ? value : cleaned.ToString();
    }

    /// <summary>What the milestones in a summary count, and who they apply to. It is the same in every report for people.</summary>
    internal const string MilestoneIntro =
        "Each row counts the assets that a dated milestone applies to, and an asset can be counted for several. "
        + "Deprecated means that use of the algorithm is discouraged and carries risk; disallowed means that it may no longer be used under that standard. "
        + "A milestone that starts after 2030 has the date 2030-12-31, so its status starts on 2031-01-01. "
        + "QDay does not know whether a milestone applies to you: the milestones for US federal systems apply only to US federal high value assets and high-impact systems, "
        + "not to national security systems.";

    /// <summary>What a milestone is not. It is the same in every report for people.</summary>
    internal const string MilestoneCaveat =
        "Milestones are for planning and reporting. They do not change whether an asset is quantum-safe, its findings, its score or its priority, and they are not a statement of compliance.";

    /// <summary>Formats the date of a milestone as <c>yyyy-MM-dd</c>, with the invariant culture.</summary>
    internal static string MilestoneDay(Milestone milestone) => milestone.Date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    /// <summary>The line before the list of sources. It is the same in every report for people.</summary>
    internal static string SourcesLine() => "Dates as published in these sources; QDay's list was last updated " + MilestoneAsOf() + ":";

    /// <summary>Formats the date QDay's list of milestones was last updated as <c>yyyy-MM-dd</c>, with the invariant culture.</summary>
    internal static string MilestoneAsOf() => MilestoneCatalog.AsOf.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    /// <summary>Formats a time for the JSON formats: in UTC, as <c>yyyy-MM-ddTHH:mm:ssZ</c>, with the invariant culture.</summary>
    /// <param name="value">The time; a value with another offset is converted to UTC first.</param>
    /// <returns>The text, for example <c>2026-12-10T08:16:45Z</c>.</returns>
    internal static string UtcSeconds(DateTimeOffset value) =>
        value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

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

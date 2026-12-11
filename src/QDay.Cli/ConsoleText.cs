// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Text;

namespace QDay.Cli;

/// <summary>Text helpers for the console: every value that comes from a scan passes through <see cref="Sanitize(string?)"/> before it is printed.</summary>
internal static class ConsoleText
{
    /// <summary>The longest value from a scan that is printed whole; a longer one is cut.</summary>
    public const int MaxLength = 200;

    /// <summary>The longest message of the tool itself that is printed whole; a longer one is cut.</summary>
    public const int MaxMessageLength = 2000;

    private const string Ellipsis = "...";
    private const string ParameterSuffixStart = " (Parameter '";
    private const char Replacement = '?';

    /// <summary>
    /// Makes a value from a scan safe to print. Every code point whose Unicode category is Control, Format, LineSeparator, ParagraphSeparator, PrivateUse, Surrogate
    /// (a surrogate that is not part of a valid pair) or OtherNotAssigned becomes one <c>?</c>, so that a name cannot move the cursor, colour the terminal, start a new line
    /// or reorder text. A valid surrogate pair is one code point: it stays, or it becomes one <c>?</c>, never two. A value longer than <see cref="MaxLength"/> characters
    /// is cut to <see cref="MaxLength"/> minus three characters plus <c>...</c>; the cut never splits a pair.
    /// </summary>
    /// <param name="value">The value; <see langword="null"/> is the same as an empty value.</param>
    /// <returns>The safe text.</returns>
    public static string Sanitize(string? value) => Sanitize(value, MaxLength);

    /// <summary>
    /// Makes a message of the tool itself (a parse error, an error message, the message of an exception) safe to print: the same rule for each character as
    /// <see cref="Sanitize(string?)"/>, but the cut is at <see cref="MaxMessageLength"/> characters, so that the part of a message that the user needs is not cut away.
    /// </summary>
    /// <param name="message">The message; <see langword="null"/> is the same as an empty message.</param>
    /// <returns>The safe text.</returns>
    public static string SanitizeMessage(string? message) => Sanitize(message, MaxMessageLength);

    /// <summary>Removes the <c>(Parameter '...')</c> that the message of an <see cref="ArgumentException"/> ends with: the name means nothing on a command line.</summary>
    /// <param name="message">The message of the exception.</param>
    /// <returns>The message without the name of the parameter.</returns>
    public static string WithoutParameterName(string message)
    {
        ArgumentNullException.ThrowIfNull(message);

        var index = message.LastIndexOf(ParameterSuffixStart, StringComparison.Ordinal);
        return index >= 0 && message.EndsWith("')", StringComparison.Ordinal) ? message[..index] : message;
    }

    /// <summary>The text to print for an <see cref="ArgumentException"/> that a command line or a setting caused: its message without the name of the parameter, made safe, cut at <see cref="MaxMessageLength"/>.</summary>
    /// <param name="exception">The exception.</param>
    /// <returns>The safe text.</returns>
    public static string ArgumentMessage(ArgumentException exception)
    {
        ArgumentNullException.ThrowIfNull(exception);

        return SanitizeMessage(WithoutParameterName(exception.Message));
    }

    /// <summary>Sanitizes a value for a column or a line: a missing or empty value is shown as <c>-</c>.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The safe text, or <c>-</c>.</returns>
    public static string Field(string? value)
    {
        var text = Sanitize(value);
        return text.Length == 0 ? "-" : text;
    }

    /// <summary>Formats a number the same way in every culture.</summary>
    /// <param name="value">The number.</param>
    /// <returns>The digits, with a minus sign when negative.</returns>
    public static string Number(int value) => value.ToString(CultureInfo.InvariantCulture);

    /// <summary>
    /// Lays rows out as a table: each cell is padded with spaces to the width of its column, cells are separated by two spaces,
    /// every line starts with <paramref name="indent"/> and no line ends with a space.
    /// </summary>
    /// <param name="rows">The rows; each has the same number of cells.</param>
    /// <param name="indent">The text every line starts with.</param>
    /// <returns>One line for each row.</returns>
    public static IReadOnlyList<string> Table(IReadOnlyList<IReadOnlyList<string>> rows, string indent)
    {
        if (rows.Count == 0)
        {
            return [];
        }

        var columns = rows[0].Count;
        var widths = new int[columns];
        foreach (var row in rows)
        {
            for (var column = 0; column < columns; column++)
            {
                widths[column] = Math.Max(widths[column], row[column].Length);
            }
        }

        var lines = new List<string>(rows.Count);
        foreach (var row in rows)
        {
            var line = new StringBuilder(indent);
            for (var column = 0; column < columns; column++)
            {
                var last = column == columns - 1;
                line.Append(last ? row[column] : row[column].PadRight(widths[column]));
                if (!last)
                {
                    line.Append("  ");
                }
            }

            lines.Add(line.ToString().TrimEnd(' '));
        }

        return lines;
    }

    // The one implementation of the rule for a character, whatever the limit: it works on code points, so that a supplementary character is judged as a whole.
    private static string Sanitize(string? value, int maxLength)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        var builder = new StringBuilder(Math.Min(value.Length, maxLength));
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            if (char.IsHighSurrogate(c) && i + 1 < value.Length && char.IsLowSurrogate(value[i + 1]))
            {
                if (IsSafe(CharUnicodeInfo.GetUnicodeCategory(char.ConvertToUtf32(c, value[i + 1]))))
                {
                    builder.Append(c).Append(value[i + 1]);
                }
                else
                {
                    builder.Append(Replacement);
                }

                i++;
            }
            else
            {
                builder.Append(IsSafe(CharUnicodeInfo.GetUnicodeCategory(c)) ? c : Replacement);
            }
        }

        if (builder.Length <= maxLength)
        {
            return builder.ToString();
        }

        var keep = maxLength - Ellipsis.Length;
        if (char.IsHighSurrogate(builder[keep - 1]))
        {
            // The cut must not split a pair: the half that would be left over is dropped.
            keep--;
        }

        return builder.ToString(0, keep) + Ellipsis;
    }

    private static bool IsSafe(UnicodeCategory category) => category is not (UnicodeCategory.Control
        or UnicodeCategory.Format
        or UnicodeCategory.LineSeparator
        or UnicodeCategory.ParagraphSeparator
        or UnicodeCategory.PrivateUse
        or UnicodeCategory.Surrogate
        or UnicodeCategory.OtherNotAssigned);
}

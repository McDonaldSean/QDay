// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;

namespace QDay.Azure.Internal;

/// <summary>
/// Tolerant readers for the rows Resource Graph returns. A missing property, a property of another type, an empty string, a string that is
/// longer than 2,048 characters and a string with a control character are all read as "not there", so one odd row cannot stop a scan and cannot carry
/// an escape sequence into a result or a console.
/// </summary>
internal static class GraphJson
{
    private const int MaxStringLength = 2048;

    /// <summary>
    /// Reads a string property. An absent property, a value that is not a string, the empty string, a string of more than 2,048 characters and a string that
    /// holds a control character (<see cref="char.IsControl(char)"/>) all give <see langword="null"/>: a row cannot put an escape sequence or a forged line into
    /// a result or a console.
    /// </summary>
    /// <param name="row">The row, a JSON object.</param>
    /// <param name="name">The property name, compared exactly.</param>
    /// <returns>The text, or <see langword="null"/>.</returns>
    public static string? GetString(JsonElement row, string name)
    {
        if (row.ValueKind != JsonValueKind.Object || !row.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.String)
        {
            return null;
        }

        return CleanText(value.GetString());
    }

    /// <summary>
    /// The text rule of 17.4 for a text that is already a string (for example the display name of a subscription that the Azure SDK read): <see langword="null"/>
    /// for a <see langword="null"/> or empty string, a string of more than 2,048 characters and a string that holds a control character
    /// (<see cref="char.IsControl(char)"/>). <see cref="GetString(JsonElement, string)"/> uses this method, so that there is one implementation of the rule.
    /// </summary>
    /// <param name="text">The text.</param>
    /// <returns>The text, or <see langword="null"/>.</returns>
    public static string? CleanText(string? text)
    {
        if (string.IsNullOrEmpty(text) || text.Length > MaxStringLength)
        {
            return null;
        }

        foreach (var c in text)
        {
            if (char.IsControl(c))
            {
                return null;
            }
        }

        return text;
    }

    /// <summary>
    /// Reads a Boolean property. Resource Graph returns <c>tobool(...)</c> as the numbers 1 and 0, so those are accepted next to
    /// <c>true</c> and <c>false</c> and the strings <c>true</c>, <c>false</c>, <c>1</c> and <c>0</c> in any casing.
    /// </summary>
    /// <param name="row">The row, a JSON object.</param>
    /// <param name="name">The property name, compared exactly.</param>
    /// <returns>The value, or <see langword="null"/> for anything else and when the property is absent.</returns>
    public static bool? GetBoolean(JsonElement row, string name)
    {
        if (row.ValueKind != JsonValueKind.Object || !row.TryGetProperty(name, out var value))
        {
            return null;
        }

        switch (value.ValueKind)
        {
            case JsonValueKind.True:
                return true;
            case JsonValueKind.False:
                return false;
            case JsonValueKind.Number:
                return value.TryGetDecimal(out var number) ? number switch
                {
                    1m => true,
                    0m => false,
                    _ => null,
                }
                : null;
            case JsonValueKind.String:
                var text = value.GetString();
                if (string.Equals(text, "true", StringComparison.OrdinalIgnoreCase) || string.Equals(text, "1", StringComparison.Ordinal))
                {
                    return true;
                }

                return string.Equals(text, "false", StringComparison.OrdinalIgnoreCase) || string.Equals(text, "0", StringComparison.Ordinal) ? false : null;
            default:
                return null;
        }
    }
}

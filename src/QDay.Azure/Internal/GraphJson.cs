// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;

namespace QDay.Azure.Internal;

/// <summary>
/// Tolerant readers for the rows Resource Graph returns. A missing property, a property of another type and an empty string are all read as
/// "not there", so one odd row cannot stop a scan.
/// </summary>
internal static class GraphJson
{
    /// <summary>Reads a string property. An absent property, a value that is not a string and the empty string give <see langword="null"/>.</summary>
    /// <param name="row">The row, a JSON object.</param>
    /// <param name="name">The property name, compared exactly.</param>
    /// <returns>The text, or <see langword="null"/>.</returns>
    public static string? GetString(JsonElement row, string name)
    {
        if (row.ValueKind != JsonValueKind.Object || !row.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.String)
        {
            return null;
        }

        var text = value.GetString();
        return string.IsNullOrEmpty(text) ? null : text;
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

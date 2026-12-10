// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Globalization;

namespace QDay.Azure.Internal;

/// <summary>Reads GUIDs written the way Azure writes them: hyphens, nothing around them.</summary>
internal static class GuidText
{
    private const int HyphenatedLength = 36;

    /// <summary>Checks that <paramref name="value"/> is a GUID in the <c>D</c> format (no trimming) and returns it in lower case.</summary>
    /// <param name="value">The text to check.</param>
    /// <param name="normalized">The GUID in lower case, or an empty string.</param>
    /// <returns><see langword="true"/> when the text is a GUID in the <c>D</c> format.</returns>
    public static bool TryNormalize([NotNullWhen(true)] string? value, out string normalized)
    {
        if (value is { Length: HyphenatedLength } && Guid.TryParseExact(value, "D", out var guid))
        {
            normalized = guid.ToString("D", CultureInfo.InvariantCulture);
            return true;
        }

        normalized = string.Empty;
        return false;
    }

    /// <summary>Checks the shape 8-4-4-4-12 of hexadecimal digits, the way the read-only guard needs it.</summary>
    /// <param name="value">The text to check.</param>
    /// <returns><see langword="true"/> when the text has that shape.</returns>
    public static bool HasGuidShape(ReadOnlySpan<char> value)
    {
        if (value.Length != HyphenatedLength)
        {
            return false;
        }

        for (var i = 0; i < value.Length; i++)
        {
            var isHyphen = i is 8 or 13 or 18 or 23;
            if (isHyphen ? value[i] != '-' : !char.IsAsciiHexDigit(value[i]))
            {
                return false;
            }
        }

        return true;
    }
}

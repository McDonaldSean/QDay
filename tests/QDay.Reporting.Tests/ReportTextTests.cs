// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;

namespace QDay.Reporting.Tests;

public class ReportTextTests
{
    [Theory]
    [InlineData(0x00AD)]
    [InlineData(0x0600)]
    [InlineData(0x200B)]
    [InlineData(0x202E)]
    [InlineData(0x2028)]
    [InlineData(0x2029)]
    [InlineData(0xFEFF)]
    [InlineData(0xFFF9)]
    [InlineData(0x034F)]
    [InlineData(0x115F)]
    [InlineData(0x1160)]
    [InlineData(0x17B4)]
    [InlineData(0x17B5)]
    [InlineData(0x180B)]
    [InlineData(0x180E)]
    [InlineData(0x180F)]
    [InlineData(0x2060)]
    [InlineData(0x2065)]
    [InlineData(0x206F)]
    [InlineData(0x3164)]
    [InlineData(0xFE00)]
    [InlineData(0xFE0F)]
    [InlineData(0xFFA0)]
    [InlineData(0xFFF0)]
    [InlineData(0xFFF8)]
    [InlineData(0x1BCA0)]
    [InlineData(0x1D173)]
    [InlineData(0xE0000)]
    [InlineData(0xE0001)]
    [InlineData(0xE0020)]
    [InlineData(0xE007F)]
    [InlineData(0xE0100)]
    [InlineData(0xE01EF)]
    [InlineData(0xE0FFF)]
    public void A_code_point_that_is_invisible_by_default_is_hidden(int codePoint)
    {
        Assert.True(ReportText.IsHidden(codePoint), "U+" + codePoint.ToString("X4", CultureInfo.InvariantCulture));
    }

    [Theory]
    [InlineData(0x0041)]
    [InlineData(0x0020)]
    [InlineData(0x00E9)]
    [InlineData(0x0300)]
    [InlineData(0x034E)]
    [InlineData(0x0350)]
    [InlineData(0x115E)]
    [InlineData(0x1161)]
    [InlineData(0x17B3)]
    [InlineData(0x17B6)]
    [InlineData(0x180A)]
    [InlineData(0x1810)]
    [InlineData(0x205F)]
    [InlineData(0x2070)]
    [InlineData(0x3163)]
    [InlineData(0x3165)]
    [InlineData(0xFDFF)]
    [InlineData(0xFE10)]
    [InlineData(0xFF9F)]
    [InlineData(0xFFA1)]
    [InlineData(0xFFEF)]
    [InlineData(0xFFFC)]
    [InlineData(0xFFFD)]
    [InlineData(0x10000)]
    [InlineData(0x1F600)]
    [InlineData(0xDFFFF)]
    [InlineData(0xE1000)]
    [InlineData(0x10FFFF)]
    public void A_visible_code_point_and_the_ones_next_to_the_hidden_ranges_are_not_hidden(int codePoint)
    {
        Assert.False(ReportText.IsHidden(codePoint), "U+" + codePoint.ToString("X4", CultureInfo.InvariantCulture));
    }
}

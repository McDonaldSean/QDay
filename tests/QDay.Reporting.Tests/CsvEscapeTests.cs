// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Reporting.Tests;

public class CsvEscapeTests
{
    [Theory]
    [InlineData(null, "")]
    [InlineData("", "")]
    [InlineData("plain", "plain")]
    [InlineData("=x", "'=x")]
    [InlineData("+x", "'+x")]
    [InlineData("-x", "'-x")]
    [InlineData("@x", "'@x")]
    [InlineData("\tx", "'\tx")]
    [InlineData("\rx", "\"'\rx\"")]
    [InlineData("a=x", "a=x")]
    [InlineData("a+x", "a+x")]
    [InlineData("a-x", "a-x")]
    [InlineData("a@x", "a@x")]
    [InlineData("a\tx", "a\tx")]
    [InlineData("a,b", "\"a,b\"")]
    [InlineData("a\"b", "\"a\"\"b\"")]
    [InlineData("a\rb", "\"a\rb\"")]
    [InlineData("a\nb", "\"a\nb\"")]
    [InlineData(" a", "\" a\"")]
    [InlineData("a ", "\"a \"")]
    [InlineData("=1,2", "\"'=1,2\"")]
    [InlineData("\"", "\"\"\"\"")]
    [InlineData(" ", "\" \"")]
    public void Escape_neutralizes_formulas_then_quotes(string? value, string expected) =>
        Assert.Equal(expected, CsvReportWriter.Escape(value));
}

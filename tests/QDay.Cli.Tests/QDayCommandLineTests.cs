// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.CommandLine;

namespace QDay.Cli.Tests;

public class QDayCommandLineTests
{
    [Theory]
    [InlineData("--help")]
    [InlineData("--version")]
    public async Task Builtin_options_exit_with_zero(string option)
    {
        var exitCode = await QDayCommandLine.Create().Parse([option]).InvokeAsync(cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(0, exitCode);
    }

    [Fact]
    public void Root_command_has_expected_description()
    {
        Assert.Equal("Find what breaks on Q-Day.", QDayCommandLine.Create().Description);
    }
}

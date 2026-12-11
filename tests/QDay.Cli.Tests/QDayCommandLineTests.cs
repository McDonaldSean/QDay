// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Cli.Tests;

public class QDayCommandLineTests
{
    [Theory]
    [InlineData("--help")]
    [InlineData("--version")]
    public async Task Builtin_options_exit_with_zero(string option)
    {
        var environment = new TestEnvironment();

        var exitCode = await environment.RunAsync(option);

        Assert.Equal(0, exitCode);
    }

    [Fact]
    public void Root_command_has_expected_description()
    {
        Assert.Equal("Find what breaks on Q-Day.", QDayCommandLine.Create(new TestEnvironment().Environment).Description);
    }

    [Fact]
    public async Task Version_is_sanitized_like_the_version_in_the_first_line_of_a_scan()
    {
        var environment = new TestEnvironment();
        environment.Use(e => e with { Version = "1.0\u001b[31m\u202E-x\r\n2" });

        var exitCode = await environment.RunAsync("--version");

        Assert.Equal(0, exitCode);
        Assert.Equal(["1.0?[31m?-x??2"], environment.OutLines);
    }

    [Fact]
    public void The_real_environment_is_wired_to_the_process()
    {
        var real = CliEnvironment.CreateReal();

        Assert.Same(Console.Out, real.Out);
        Assert.Same(Console.Error, real.Error);
        Assert.Equal(System.Environment.CurrentDirectory, real.CurrentDirectory);
        Assert.Equal(System.Environment.GetEnvironmentVariable("PATH"), real.GetEnvironmentVariable("PATH"));
        Assert.Equal(QDay.Reporting.ReportWriters.All, real.ReportWriters);
        Assert.NotEmpty(real.ReportWriters);
    }


    [Fact]
    public async Task A_version_of_300_characters_is_cut_like_a_value_from_a_scan()
    {
        var environment = new TestEnvironment();
        environment.Use(e => e with { Version = new string('v', 300) });

        var exitCode = await environment.RunAsync("--version");

        Assert.Equal(ExitCodes.Success, exitCode);
        Assert.Equal([new string('v', 197) + "..."], environment.OutLines);
    }
}

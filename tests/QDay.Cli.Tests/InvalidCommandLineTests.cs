// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Cli.Tests;

public class InvalidCommandLineTests
{
    public static TheoryData<string[], string> Cases => new()
    {
        { ["scan", "--subscription", "not-a-guid"], "--subscription" },
        { ["scan", "--subscription", "11111111111111111111111111111111"], "--subscription" },
        { ["scan", "--subscription", "11111111-1111-1111-1111-111111111111", "--subscription", "nope"], "--subscription" },
        { ["scan", "--management-group", "not valid!"], "--management-group" },
        { ["scan", "--vault", "https://example.com"], "--vault" },
        { ["scan", "--vault", "http://kv-qday-main.vault.azure.net"], "--vault" },
        { ["scan", "--vault", "not a uri"], "--vault" },
        { ["scan", "--cloud", "mars"], "mars" },
        { ["scan", "--credential", "magic"], "magic" },
        { ["scan", "--output", "pdf"], "pdf" },
        { ["scan", "--output", "csv,pdf"], "pdf" },
        { ["scan", "--output", "csv,"], "csv" },
        { ["scan", "--fail-on", "severe"], "severe" },
        { ["scan", "--top", "-1"], "--top" },
        { ["scan", "--top", "many"], "many" },
        { ["scan", "--out", "somewhere"], "--out" },
        { ["scan", "--quiet", "--verbose"], "--quiet" },
        { ["scan", "--no-such-option"], "--no-such-option" },
        { ["scan", "stray"], "stray" },
        { ["no-such-command"], "no-such-command" },
        { ["scan", "--tenant", "x y"], "--tenant" },
        { ["scan", "--output", "csv", "--out", ""], "--out" },
        { ["scan", "--output", "csv", "--out", " "], "--out" },
        { ["scan", "--output", "csv", "--out", "\t"], "--out" },
        { ["scan", "--output", "csv", "--out", "a\0b"], "--out" },
    };

    [Theory]
    [InlineData("a\u0001b")]
    [InlineData("a|b")]
    [InlineData("a<b")]
    [InlineData("a\"b")]
    [InlineData("dir\\a:b")]
    [InlineData("a?b")]
    [InlineData("a*b")]
    public async Task An_out_with_a_character_that_a_windows_path_cannot_hold_is_an_invalid_command_line_there(string value)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Another system accepts this path.");
        var environment = new TestEnvironment();

        var exitCode = await environment.RunAsync("scan", "--quiet", "--output", "csv", "--out", value);

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Contains("--out", environment.ErrorText, StringComparison.Ordinal);
        Assert.DoesNotContain("Unexpected error", environment.ErrorText, StringComparison.Ordinal);
        Assert.Equal(0, environment.EnginesCreated);
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public async Task An_invalid_command_line_prints_a_message_and_exits_with_3_without_creating_an_engine(string[] args, string expectedInMessage)
    {
        var environment = new TestEnvironment();

        var exitCode = await environment.RunAsync(args);

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Contains(expectedInMessage, environment.ErrorText, StringComparison.Ordinal);
        Assert.Empty(environment.OutText);
        Assert.Equal(0, environment.EnginesCreated);
    }

    [Fact]
    public async Task No_command_is_an_invalid_command_line_with_a_message_and_no_result()
    {
        // The text of the message is the library's and depends on the language of the machine, so only the fact that there is one is checked.
        var environment = new TestEnvironment();

        var exitCode = await environment.RunAsync();

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Empty(environment.OutText);
        Assert.Equal(0, environment.EnginesCreated);
        Assert.NotEmpty(environment.ErrorText);
    }

    [Fact]
    public async Task The_message_for_a_vault_that_is_not_https_is_not_cut_and_says_what_to_use()
    {
        var environment = new TestEnvironment();

        var exitCode = await environment.RunAsync("scan", "--vault", "http://kv-qday-main.vault.azure.net");

        Assert.Equal(ExitCodes.Failed, exitCode);
        var message = Assert.Single(environment.ErrorLines);
        Assert.Equal("Invalid value 'http://kv-qday-main.vault.azure.net' for option '--vault': " + AzureOptionsFactory.CheckVault("http://kv-qday-main.vault.azure.net"), message);
        Assert.True(message.Length > ConsoleText.MaxLength, message);
        Assert.False(message.EndsWith("...", StringComparison.Ordinal), message);
    }

    [Fact]
    public async Task A_bad_subscription_message_does_not_name_a_library_parameter()
    {
        var environment = new TestEnvironment();

        await environment.RunAsync("scan", "--subscription", "nope");

        Assert.DoesNotContain("Parameter", environment.ErrorText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_out_that_is_empty_is_refused_before_the_scan_and_nothing_is_written()
    {
        using var directory = new TempDirectory();
        var environment = new TestEnvironment();
        environment.Use(e => e with { CurrentDirectory = directory.Path });
        Directory.CreateDirectory(directory.Path);

        var exitCode = await environment.RunAsync("scan", "--quiet", "--output", "csv", "--out", "");

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Contains("--out", environment.ErrorText, StringComparison.Ordinal);
        Assert.DoesNotContain("Unexpected error", environment.ErrorText, StringComparison.Ordinal);
        Assert.Empty(environment.OutText);
        Assert.Equal(0, environment.EnginesCreated);
        Assert.Empty(directory.Files());
    }

    [Theory]
    [InlineData("@args.rsp")]
    [InlineData("@")]
    [InlineData("@-")]
    public async Task A_response_file_token_is_an_ordinary_invalid_argument_and_the_file_is_not_read(string token)
    {
        var environment = new TestEnvironment();

        var exitCode = await environment.RunAsync(token);

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Equal(0, environment.EnginesCreated);
        Assert.Empty(environment.OutText);
        Assert.Contains(token, environment.ErrorText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_response_file_that_exists_is_not_read_and_its_content_is_not_run()
    {
        // The file holds a valid command line. If it were read, "permissions" would run and create an engine.
        using var directory = new TempDirectory();
        Directory.CreateDirectory(directory.Path);
        var file = directory.Combine("args.rsp");
        await File.WriteAllTextAsync(file, "permissions", TestContext.Current.CancellationToken);
        var environment = new TestEnvironment();

        var exitCode = await environment.RunAsync("@" + file);

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Equal(0, environment.EnginesCreated);
        Assert.Empty(environment.OutText);
        Assert.Contains("@" + file, environment.ErrorText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_response_file_next_to_a_command_is_not_read_either()
    {
        using var directory = new TempDirectory();
        Directory.CreateDirectory(directory.Path);
        var file = directory.Combine("args.rsp");
        await File.WriteAllTextAsync(file, "--top 1", TestContext.Current.CancellationToken);
        var environment = new TestEnvironment();

        var exitCode = await environment.RunAsync("scan", "--quiet", "@" + file);

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Equal(0, environment.EnginesCreated);
        Assert.Empty(environment.OutText);
    }

    [Theory]
    [InlineData("[suggest]")]
    [InlineData("[diagram]")]
    [InlineData("[env:AZURE_CLIENT_ID=x]")]
    public async Task A_directive_does_nothing_and_a_command_line_that_holds_only_one_is_invalid(string directive)
    {
        var environment = new TestEnvironment();

        var exitCode = await environment.RunAsync(directive);

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Empty(environment.OutText);
        Assert.Equal(0, environment.EnginesCreated);
        Assert.NotEmpty(environment.ErrorText);
    }

    [Fact]
    public void The_root_command_has_no_directive()
    {
        Assert.Empty(QDayCommandLine.Create(new TestEnvironment().Environment).Directives);
    }

    [Fact]
    public async Task Every_problem_of_a_command_line_is_reported()
    {
        var environment = new TestEnvironment();

        var exitCode = await environment.RunAsync("scan", "--subscription", "bad", "--cloud", "mars");

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Contains("--subscription", environment.ErrorText, StringComparison.Ordinal);
        Assert.Contains("mars", environment.ErrorText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_library_does_not_choose_the_exit_code_of_a_parse_error()
    {
        // The library's own exit code for a parse error is 1, which the tool uses for "findings reached --fail-on".
        var environment = new TestEnvironment();

        var exitCode = await environment.RunAsync("scan", "--no-such-option");

        Assert.NotEqual(1, exitCode);
        Assert.Equal(3, exitCode);
    }

    [Fact]
    public async Task A_parse_error_message_cannot_inject_control_characters()
    {
        var environment = new TestEnvironment();

        var exitCode = await environment.RunAsync("scan", "--cloud", "x\u001b[31m\u202Ey");

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.DoesNotContain('\u001b', environment.ErrorText);
        Assert.DoesNotContain('\u202E', environment.ErrorText);
    }

    [Fact]
    public async Task Help_wins_over_a_parse_error_the_way_the_library_does_it()
    {
        var environment = new TestEnvironment();

        var exitCode = await environment.RunAsync("scan", "--top", "-1", "--help");

        Assert.Equal(0, exitCode);
        Assert.Contains("--top", environment.OutText, StringComparison.Ordinal);
    }


    [Theory]
    [InlineData("[suggest] permissions")]
    [InlineData("[diagram] permissions")]
    [InlineData("[env:QDAY_TEST_X=1] permissions")]
    [InlineData("[unknown] scan --subscription 00000000-0000-0000-0000-000000000001")]
    [InlineData("[suggest] --help")]
    [InlineData("[suggest] --version")]
    public async Task A_directive_in_front_of_a_command_is_an_invalid_command_line(string commandLine)
    {
        var environment = new TestEnvironment();
        var args = commandLine.Split(' ');

        var exitCode = await environment.RunAsync(args);

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Empty(environment.OutText);
        Assert.Equal(0, environment.EnginesCreated);
        Assert.Equal([$"Unrecognized command or argument '{args[0]}'."], environment.ErrorLines);
    }

    [Fact]
    public async Task A_directive_is_sanitized_in_the_message()
    {
        var environment = new TestEnvironment();

        var exitCode = await environment.RunAsync("[a\u001bb]", "permissions");

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Equal(["Unrecognized command or argument '[a?b]'."], environment.ErrorLines);
    }

    [Fact]
    public async Task Brackets_inside_an_option_value_that_is_refused_are_refused_as_before()
    {
        var environment = new TestEnvironment();

        var exitCode = await environment.RunAsync("scan", "--subscription", "[suggest]");

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Equal(0, environment.EnginesCreated);
        Assert.Contains("Invalid value '[suggest]' for option '--subscription'", environment.ErrorText, StringComparison.Ordinal);
        Assert.DoesNotContain("Unrecognized command or argument", environment.ErrorText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Brackets_inside_an_option_value_that_is_accepted_are_accepted_as_before()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Another system may refuse this name.");
        using var directory = new TempDirectory();
        var environment = new TestEnvironment();
        environment.Scan.Assets.Add(TestAssets.Safe());
        environment.Use(e => e with { CurrentDirectory = directory.Path });

        var exitCode = await environment.RunAsync("scan", "--quiet", "--output", "csv", "--out", "[suggest]");

        Assert.Equal(ExitCodes.Success, exitCode);
        Assert.Equal(1, environment.EnginesCreated);
        Assert.True(File.Exists(Path.Combine(directory.Path, "[suggest]", "qday-report.csv")));
    }
}

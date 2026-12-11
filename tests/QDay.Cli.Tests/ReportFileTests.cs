// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Model;
using QDay.Reporting;

namespace QDay.Cli.Tests;

public class ReportFileTests
{
    private static readonly string[] AllFiles = ["qday-report.cdx.json", "qday-report.csv", "qday-report.html", "qday-report.md", "qday-report.sarif"];

    // The base of a relative path in the pure checks; nothing is created there.
    private static readonly string BaseDirectory = Path.GetTempPath();

    private static TestEnvironment ScanWithFindings()
    {
        var environment = new TestEnvironment();
        environment.Scan.Assets.AddRange([TestAssets.Safe(), TestAssets.Vulnerable(), TestAssets.Unknown()]);
        environment.Scan.Skipped.AddRange([TestAssets.Skipped("/fake/s1"), TestAssets.Skipped("/fake/s2", SkipReason.Throttled, "429")]);
        return environment;
    }

    [Fact]
    public async Task Csv_creates_the_directory_and_a_file_with_a_header_row_and_a_row_for_each_finding_and_skipped_resource()
    {
        using var directory = new TempDirectory();
        var environment = ScanWithFindings();

        var exitCode = await environment.RunAsync("scan", "--quiet", "--output", "csv", "--out", directory.Path);

        Assert.Equal(ExitCodes.IncompleteScan, exitCode);
        Assert.Equal(["qday-report.csv"], directory.Files());
        var rows = (await File.ReadAllTextAsync(directory.Combine("qday-report.csv"), TestContext.Current.CancellationToken)).TrimEnd().Split("\r\n");
        Assert.StartsWith("record,priority,score,rule_id,", rows[0], StringComparison.Ordinal);

        // The header, two findings and two skipped resources.
        Assert.Equal(5, rows.Length);
        Assert.Equal(2, rows.Count(row => row.StartsWith("finding,", StringComparison.Ordinal)));
        Assert.Equal(2, rows.Count(row => row.StartsWith("skipped,", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task Reports_are_written_for_an_incomplete_scan_too()
    {
        using var directory = new TempDirectory();
        var environment = new TestEnvironment();
        environment.Scan.Skipped.Add(TestAssets.Skipped("/fake/only-skipped"));

        var exitCode = await environment.RunAsync("scan", "--quiet", "--output", "csv", "--out", directory.Path);

        Assert.Equal(ExitCodes.IncompleteScan, exitCode);
        Assert.Contains("/fake/only-skipped", await File.ReadAllTextAsync(directory.Combine("qday-report.csv"), TestContext.Current.CancellationToken), StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_existing_report_is_overwritten()
    {
        using var directory = new TempDirectory();
        Directory.CreateDirectory(directory.Path);
        await File.WriteAllTextAsync(directory.Combine("qday-report.csv"), "OLD CONTENT", TestContext.Current.CancellationToken);
        var environment = ScanWithFindings();

        await environment.RunAsync("scan", "--quiet", "--output", "csv", "--out", directory.Path);

        var content = await File.ReadAllTextAsync(directory.Combine("qday-report.csv"), TestContext.Current.CancellationToken);
        Assert.DoesNotContain("OLD CONTENT", content, StringComparison.Ordinal);
        Assert.StartsWith("record,", content, StringComparison.Ordinal);
        Assert.Equal(["qday-report.csv"], directory.Files());
    }

    [Fact]
    public async Task A_format_named_twice_in_any_spelling_writes_one_file()
    {
        using var directory = new TempDirectory();
        var environment = ScanWithFindings();

        await environment.RunAsync("scan", "--quiet", "--output", "csv,CSV", "--output", "csv", "--out", directory.Path);

        Assert.Equal(["qday-report.csv"], directory.Files());
        Assert.Equal(1, environment.OutLines.Count(line => line.EndsWith("qday-report.csv", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task All_five_formats_are_written_and_listed_in_the_order_of_the_writers()
    {
        using var directory = new TempDirectory();
        var environment = ScanWithFindings();

        // The order on the command line is not the order of the writers.
        await environment.RunAsync("scan", "--quiet", "--output", "cbom,sarif,md,html,csv", "--out", directory.Path);

        Assert.Equal(AllFiles, directory.Files());
        foreach (var name in AllFiles)
        {
            Assert.True(new FileInfo(directory.Combine(name)).Length > 0, name);
        }

        var start = Array.IndexOf(environment.OutLines, "Reports:");
        Assert.True(start >= 0, environment.OutText);
        var expected = ReportWriters.All.Select(writer => "  " + Path.GetFullPath(directory.Combine(writer.DefaultFileName)));
        Assert.Equal(expected, environment.OutLines.Skip(start + 1).Take(5));
        Assert.Equal(["qday-report.cdx.json", "qday-report.sarif", "qday-report.md", "qday-report.html", "qday-report.csv"], ReportWriters.All.Select(writer => writer.DefaultFileName));
    }

    [Fact]
    public async Task The_reports_come_before_the_hints_and_after_the_blocks()
    {
        using var directory = new TempDirectory();
        var environment = ScanWithFindings();

        await environment.RunAsync("scan", "--quiet", "--output", "csv", "--out", directory.Path);

        var lines = environment.OutLines;
        var reports = Array.IndexOf(lines, "Reports:");
        Assert.True(reports > Array.FindIndex(lines, line => line.StartsWith("Not read", StringComparison.Ordinal)));
        Assert.Equal(string.Empty, lines[reports - 1]);
        Assert.Equal("  " + Path.GetFullPath(directory.Combine("qday-report.csv")), lines[reports + 1]);
        Assert.Equal(string.Empty, lines[reports + 2]);
        Assert.StartsWith("The scan is incomplete", lines[reports + 3], StringComparison.Ordinal);
    }

    [Fact]
    public async Task Without_output_no_file_is_written_and_there_is_no_reports_block()
    {
        using var directory = new TempDirectory();
        Directory.CreateDirectory(directory.Path);
        var environment = ScanWithFindings();
        environment.Use(e => e with { CurrentDirectory = directory.Path });

        await environment.RunAsync("scan", "--quiet");

        Assert.Empty(directory.Files());
        Assert.DoesNotContain("Reports:", environment.OutText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Without_out_the_files_go_to_the_current_directory_of_the_environment()
    {
        using var directory = new TempDirectory();
        Directory.CreateDirectory(directory.Path);
        var environment = ScanWithFindings();
        environment.Use(e => e with { CurrentDirectory = directory.Path });

        await environment.RunAsync("scan", "--quiet", "--output", "csv");

        Assert.Equal(["qday-report.csv"], directory.Files());
    }

    [Fact]
    public async Task The_formats_come_from_the_list_of_writers_of_the_environment()
    {
        using var directory = new TempDirectory();
        var environment = ScanWithFindings();
        environment.Use(e => e with { ReportWriters = [new FakeWriter("alpha", "a.txt"), new FakeWriter("beta", "b.txt")] });

        var help = new TestEnvironment();
        help.Use(e => e with { ReportWriters = [new FakeWriter("alpha", "a.txt"), new FakeWriter("beta", "b.txt")] });
        await help.RunAsync("scan", "--help");
        var unknown = new TestEnvironment();
        unknown.Use(e => e with { ReportWriters = [new FakeWriter("alpha", "a.txt"), new FakeWriter("beta", "b.txt")] });
        var unknownExit = await unknown.RunAsync("scan", "--output", "csv");
        var exitCode = await environment.RunAsync("scan", "--quiet", "--output", "BETA", "--out", directory.Path);

        Assert.Contains("alpha, beta", help.OutText, StringComparison.Ordinal);
        Assert.DoesNotContain("cbom", help.OutText, StringComparison.Ordinal);
        Assert.Equal(ExitCodes.Failed, unknownExit);
        Assert.Contains("'csv'", unknown.ErrorText, StringComparison.Ordinal);
        Assert.Contains("alpha, beta", unknown.ErrorText, StringComparison.Ordinal);
        Assert.Equal(ExitCodes.IncompleteScan, exitCode);
        Assert.Equal(["b.txt"], directory.Files());
    }

    [Fact]
    public async Task Output_pointing_at_an_existing_file_gives_exit_code_3_after_the_console_result()
    {
        using var directory = new TempDirectory();
        Directory.CreateDirectory(directory.Path);
        var file = directory.Combine("not-a-directory");
        await File.WriteAllTextAsync(file, "x", TestContext.Current.CancellationToken);
        var environment = ScanWithFindings();

        var exitCode = await environment.RunAsync("scan", "--quiet", "--output", "csv", "--out", file);

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Equal("QDay " + TestEnvironment.Version, environment.OutLines[0]);
        Assert.DoesNotContain("Reports:", environment.OutText, StringComparison.Ordinal);
        var message = Assert.Single(environment.ErrorLines);
        Assert.StartsWith("Could not write " + file + ": ", message, StringComparison.Ordinal);
        Assert.Equal("x", await File.ReadAllTextAsync(file, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_writer_that_fails_part_way_leaves_no_temporary_file_and_keeps_the_earlier_report()
    {
        using var directory = new TempDirectory();
        Directory.CreateDirectory(directory.Path);
        await File.WriteAllTextAsync(directory.Combine("a.txt"), "EARLIER REPORT", TestContext.Current.CancellationToken);
        var environment = ScanWithFindings();
        environment.Use(e => e with
        {
            ReportWriters = [new FakeWriter("alpha", "a.txt", async (stream, token) =>
            {
                await stream.WriteAsync("PARTIAL"u8.ToArray(), token);
                await stream.FlushAsync(token);
                throw new IOException("The disk is full.");
            })],
        });

        var exitCode = await environment.RunAsync("scan", "--quiet", "--output", "alpha", "--out", directory.Path);

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Equal(["a.txt"], directory.Files());
        Assert.Equal("EARLIER REPORT", await File.ReadAllTextAsync(directory.Combine("a.txt"), TestContext.Current.CancellationToken));
        Assert.Equal("Could not write " + Path.GetFullPath(directory.Combine("a.txt")) + ": The disk is full.", Assert.Single(environment.ErrorLines));
        Assert.Equal("QDay " + TestEnvironment.Version, environment.OutLines[0]);
        Assert.DoesNotContain("Reports:", environment.OutText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_write_that_is_cancelled_part_way_leaves_no_temporary_file_and_keeps_the_earlier_report()
    {
        using var directory = new TempDirectory();
        Directory.CreateDirectory(directory.Path);
        await File.WriteAllTextAsync(directory.Combine("a.txt"), "EARLIER REPORT", TestContext.Current.CancellationToken);
        using var source = new CancellationTokenSource();
        var environment = ScanWithFindings();
        environment.Use(e => e with
        {
            ReportWriters = [new FakeWriter("alpha", "a.txt", async (stream, token) =>
            {
                await stream.WriteAsync("PARTIAL"u8.ToArray(), token);
                await stream.FlushAsync(token);
                await source.CancelAsync();
                token.ThrowIfCancellationRequested();
            })],
        });

        var exitCode = await environment.RunAsync(source.Token, "scan", "--quiet", "--output", "alpha", "--out", directory.Path);

        Assert.Equal(ExitCodes.Cancelled, exitCode);
        Assert.Equal(["a.txt"], directory.Files());
        Assert.Equal("EARLIER REPORT", await File.ReadAllTextAsync(directory.Combine("a.txt"), TestContext.Current.CancellationToken));
        Assert.Equal(["Cancelled."], environment.ErrorLines);
        Assert.Empty(environment.OutText);
    }

    [Fact]
    public async Task A_writer_that_throws_something_unexpected_gives_exit_code_3_without_a_result_and_leaves_no_temporary_file()
    {
        using var directory = new TempDirectory();
        var environment = ScanWithFindings();
        environment.Use(e => e with
        {
            ReportWriters = [new FakeWriter("alpha", "a.txt", async (stream, token) =>
            {
                await stream.WriteAsync("PARTIAL"u8.ToArray(), token);
                throw new InvalidOperationException("broken writer");
            })],
        });

        var exitCode = await environment.RunAsync("scan", "--quiet", "--output", "alpha", "--out", directory.Path);

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Empty(directory.Files());
        Assert.Equal(["Unexpected error: InvalidOperationException"], environment.ErrorLines);
        Assert.Empty(environment.OutText);
    }

    [Fact]
    public async Task The_final_file_does_not_exist_until_the_report_is_complete_and_the_temporary_file_is_next_to_it()
    {
        using var directory = new TempDirectory();
        var environment = ScanWithFindings();
        string[] filesWhileWriting = [];
        bool finalExistedWhileWriting = true;
        environment.Use(e => e with
        {
            ReportWriters = [new FakeWriter("alpha", "a.txt", async (stream, token) =>
            {
                await stream.WriteAsync("HALF"u8.ToArray(), token);
                await stream.FlushAsync(token);
                filesWhileWriting = directory.Files();
                finalExistedWhileWriting = File.Exists(directory.Combine("a.txt"));
            })],
        });

        await environment.RunAsync("scan", "--quiet", "--output", "alpha", "--out", directory.Path);

        Assert.False(finalExistedWhileWriting);
        var temporary = Assert.Single(filesWhileWriting);
        Assert.StartsWith("a.txt.", temporary, StringComparison.Ordinal);
        Assert.EndsWith(".tmp", temporary, StringComparison.Ordinal);
        Assert.Equal(["a.txt"], directory.Files());
    }

    [Fact]
    public async Task When_the_second_file_cannot_be_written_the_first_is_kept_and_listed()
    {
        using var directory = new TempDirectory();
        var environment = ScanWithFindings();
        environment.Use(e => e with
        {
            ReportWriters =
            [
                new FakeWriter("alpha", "a.txt", async (stream, token) => await stream.WriteAsync("A"u8.ToArray(), token)),
                new FakeWriter("beta", "b.txt", (_, _) => throw new UnauthorizedAccessException("Access denied.")),
            ],
        });

        var exitCode = await environment.RunAsync("scan", "--quiet", "--output", "alpha,beta", "--out", directory.Path);

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Equal(["a.txt"], directory.Files());
        Assert.Equal(["Reports:", "  " + Path.GetFullPath(directory.Combine("a.txt"))], environment.OutLines.SkipWhile(line => line != "Reports:").Take(2));
        Assert.Equal("Could not write " + Path.GetFullPath(directory.Combine("b.txt")) + ": Access denied.", Assert.Single(environment.ErrorLines));
    }

    [Fact]
    public async Task Formats_with_spaces_after_the_comma_are_written()
    {
        using var directory = new TempDirectory();
        var environment = new TestEnvironment();
        environment.Scan.Assets.Add(TestAssets.Safe());

        var exitCode = await environment.RunAsync("scan", "--quiet", "--output", "csv, md", "--out", directory.Path);

        Assert.Equal(0, exitCode);
        Assert.Equal(["qday-report.csv", "qday-report.md"], directory.Files());
    }

    [Fact]
    public async Task A_relative_out_directory_is_listed_as_a_full_path()
    {
        using var directory = new TempDirectory();
        var environment = new TestEnvironment();
        environment.Scan.Assets.Add(TestAssets.Safe());
        environment.Use(e => e with { CurrentDirectory = directory.Path });

        await environment.RunAsync("scan", "--quiet", "--output", "csv", "--out", "reports");

        Assert.Contains("  " + Path.GetFullPath(directory.Combine(Path.Combine("reports", "qday-report.csv"))), environment.OutLines);
        Assert.Equal(["reports"], Directory.GetDirectories(directory.Path).Select(Path.GetFileName));
    }

    [Fact]
    public async Task The_temporary_file_name_has_a_random_part()
    {
        using var directory = new TempDirectory();
        var environment = new TestEnvironment();
        var seen = new List<string>();
        environment.Use(e => e with
        {
            ReportWriters = [new FakeWriter("alpha", "a.txt", (stream, token) =>
            {
                seen.AddRange(directory.Files().Where(f => f.EndsWith(".tmp", StringComparison.Ordinal)));
                return stream.WriteAsync("x"u8.ToArray(), token).AsTask();
            })],
        });

        await environment.RunAsync("scan", "--quiet", "--output", "alpha", "--out", directory.Path);
        await environment.RunAsync("scan", "--quiet", "--output", "alpha", "--out", directory.Path);

        Assert.Equal(2, seen.Count);
        Assert.NotEqual(seen[0], seen[1]);
        Assert.All(seen, name => Assert.Matches("^a\\.txt\\.[0-9a-f]{32}\\.tmp$", name));
    }

    [Fact]
    public async Task A_write_failure_message_cannot_inject_control_characters()
    {
        using var directory = new TempDirectory();
        var environment = new TestEnvironment();
        environment.Scan.Assets.Add(TestAssets.Safe());
        environment.Use(e => e with { ReportWriters = [FailingWriter("bad \u001b[31m name\r\n\u202E")] });

        var exitCode = await environment.RunAsync("scan", "--quiet", "--output", "alpha", "--out", directory.Path);

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.DoesNotContain('\u001b', environment.ErrorText);
        Assert.DoesNotContain('\r', environment.ErrorText);
        Assert.DoesNotContain('\u202E', environment.ErrorText);
        Assert.Single(environment.ErrorLines);
    }

    [Fact]
    public async Task A_write_failure_path_cannot_inject_control_characters()
    {
        using var directory = new TempDirectory();
        var environment = new TestEnvironment();
        environment.Scan.Assets.Add(TestAssets.Safe());
        environment.Use(e => e with { ReportWriters = [FailingWriter("x", "a\u001b[31m.txt")] });

        var exitCode = await environment.RunAsync("scan", "--quiet", "--output", "alpha", "--out", directory.Path);

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.StartsWith("Could not write ", Assert.Single(environment.ErrorLines), StringComparison.Ordinal);
        Assert.DoesNotContain('\u001b', environment.ErrorText);
    }

    [Fact]
    public async Task A_write_failure_message_is_not_cut_at_200_characters()
    {
        using var directory = new TempDirectory();
        var environment = new TestEnvironment();
        environment.Scan.Assets.Add(TestAssets.Safe());
        environment.Use(e => e with { ReportWriters = [FailingWriter(new string('m', 700))] });

        await environment.RunAsync("scan", "--quiet", "--output", "alpha", "--out", directory.Path);

        Assert.Equal("Could not write " + Path.GetFullPath(directory.Combine("a.txt")) + ": " + new string('m', 700), Assert.Single(environment.ErrorLines));
    }

    [Fact]
    public async Task A_write_failure_message_is_cut_at_2000_characters()
    {
        using var directory = new TempDirectory();
        var environment = new TestEnvironment();
        environment.Scan.Assets.Add(TestAssets.Safe());
        environment.Use(e => e with { ReportWriters = [FailingWriter(new string('m', 3000))] });

        await environment.RunAsync("scan", "--quiet", "--output", "alpha", "--out", directory.Path);

        var line = Assert.Single(environment.ErrorLines);
        Assert.Equal(2000, line.Length);
        Assert.EndsWith("mmm...", line, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_temporary_file_that_cannot_be_deleted_does_not_hide_the_write_error()
    {
        using var directory = new TempDirectory();
        Directory.CreateDirectory(directory.Path);
        var environment = new TestEnvironment();
        environment.Scan.Assets.Add(TestAssets.Safe());
        string? stuck = null;
        environment.Use(e => e with
        {
            ReportWriters = [FailingWriter("the real problem", before: () =>
            {
                stuck = Directory.GetFiles(directory.Path).Single();
                File.SetAttributes(stuck, FileAttributes.ReadOnly);
            })],
        });

        try
        {
            var exitCode = await environment.RunAsync("scan", "--quiet", "--output", "alpha", "--out", directory.Path);

            Assert.Equal(ExitCodes.Failed, exitCode);
            Assert.EndsWith(": the real problem", Assert.Single(environment.ErrorLines), StringComparison.Ordinal);
        }
        finally
        {
            if (stuck is not null && File.Exists(stuck))
            {
                File.SetAttributes(stuck, FileAttributes.Normal);
            }
        }
    }

    // A directory that the file system refuses with an exception that is not an I/O exception. The command line refuses these before the scan; the settings of a scan are given
    // directly here, so that the code that writes the files is reached with them.
    public static TheoryData<string> DirectoriesThatAreRefusedWithAnArgumentException => new()
    {
        string.Empty,
        "a\0b",
    };

    [Theory]
    [MemberData(nameof(DirectoriesThatAreRefusedWithAnArgumentException))]
    public async Task An_argument_exception_from_creating_the_directory_is_a_write_failure_after_the_result_was_printed(string directory)
    {
        var environment = ScanWithFindings();
        var error = new StringWriter { NewLine = "\n" };

        var exitCode = await ScanCommand.RunAsync(new ScanSettings { Reports = [new FakeWriter("alpha", "a.txt")], OutDirectory = directory, Quiet = true }, environment.Environment, new LineWriter(error), TestContext.Current.CancellationToken);

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Equal("QDay " + TestEnvironment.Version, environment.OutLines[0]);
        var line = Assert.Single(error.ToString().TrimEnd('\n').Split('\n'));
        Assert.StartsWith("Could not write ", line, StringComparison.Ordinal);
        Assert.DoesNotContain("Unexpected error", line, StringComparison.Ordinal);
        Assert.DoesNotContain("(Parameter", line, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(" ")]
    [InlineData("a:b")]
    [InlineData("a|b")]
    public async Task A_path_that_a_windows_file_system_refuses_is_a_write_failure_after_the_result_was_printed(string directory)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Another system accepts this path.");
        var environment = ScanWithFindings();
        var error = new StringWriter { NewLine = "\n" };

        var exitCode = await ScanCommand.RunAsync(new ScanSettings { Reports = [new FakeWriter("alpha", "a.txt")], OutDirectory = directory, Quiet = true }, environment.Environment, new LineWriter(error), TestContext.Current.CancellationToken);

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Equal("QDay " + TestEnvironment.Version, environment.OutLines[0]);
        Assert.StartsWith("Could not write ", Assert.Single(error.ToString().TrimEnd('\n').Split('\n')), StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_argument_exception_from_the_file_name_of_a_writer_is_a_write_failure_and_nothing_is_left_behind()
    {
        // A writer whose file name the file system refuses: the temporary file cannot be created.
        using var directory = new TempDirectory();
        var environment = ScanWithFindings();
        environment.Use(e => e with { ReportWriters = [new FakeWriter("alpha", "a\0b.txt")] });

        var exitCode = await environment.RunAsync("scan", "--quiet", "--output", "alpha", "--out", directory.Path);

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Equal("QDay " + TestEnvironment.Version, environment.OutLines[0]);
        Assert.StartsWith("Could not write ", Assert.Single(environment.ErrorLines), StringComparison.Ordinal);
        Assert.Empty(directory.Files());
    }

    [Fact]
    public async Task An_argument_exception_that_a_writer_throws_is_not_taken_for_a_path_problem()
    {
        using var directory = new TempDirectory();
        var environment = ScanWithFindings();
        environment.Use(e => e with { ReportWriters = [new FakeWriter("alpha", "a.txt", (_, _) => throw new ArgumentException("a bug of the writer"))] });

        var exitCode = await environment.RunAsync("scan", "--quiet", "--output", "alpha", "--out", directory.Path);

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Equal(["Unexpected error: ArgumentException"], environment.ErrorLines);
        Assert.Empty(environment.OutText);
        Assert.Empty(directory.Files());
    }

    [Fact]
    public async Task The_result_of_a_scan_is_printed_when_the_directory_cannot_be_created_and_the_scan_was_incomplete()
    {
        var environment = ScanWithFindings();
        var error = new StringWriter { NewLine = "\n" };

        var exitCode = await ScanCommand.RunAsync(new ScanSettings { Reports = [new FakeWriter("alpha", "a.txt")], OutDirectory = string.Empty, Quiet = true, FailOn = QDay.Core.Model.FindingPriority.High }, environment.Environment, new LineWriter(error), TestContext.Current.CancellationToken);

        // The failure to write wins over the exit code of the findings: 3, not 1 or 2; the result is there.
        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Contains("Scan status: Partial", environment.OutLines);
        Assert.Contains("The scan is incomplete: what could not be read is not in the results. \"qday permissions\" lists what the scan needs.", environment.OutLines);
    }

    [Theory]
    [InlineData("reports")]
    [InlineData("a b")]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData("sub/dir")]
    public void A_valid_directory_has_no_message(string value)
    {
        Assert.Null(ReportFiles.CheckDirectory(value, BaseDirectory));
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("\t\r\n")]
    [InlineData("a\0b")]
    [InlineData("\0")]
    public void A_directory_that_is_empty_blank_or_holds_a_nul_has_a_message(string value)
    {
        Assert.NotNull(ReportFiles.CheckDirectory(value, BaseDirectory));
    }

    [Theory]
    [InlineData("a\u0001b")]
    [InlineData("a|b")]
    [InlineData("a<b")]
    [InlineData("a>b")]
    [InlineData("a\"b")]
    [InlineData("dir\\a:b")]
    [InlineData("::")]
    [InlineData("a?b")]
    [InlineData("a*b")]
    public void A_directory_that_a_windows_path_cannot_hold_has_a_message_there(string value)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Another system accepts this path.");

        Assert.NotNull(ReportFiles.CheckDirectory(value, BaseDirectory));
    }

    [Theory]
    [InlineData("C:\\reports")]
    [InlineData("c:reports")]
    [InlineData("a:b")]
    [InlineData("\\\\?\\C:\\reports")]
    public void A_drive_in_a_windows_path_is_not_taken_for_a_character_that_a_path_cannot_hold(string value)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Another system reads these as names.");

        Assert.Null(ReportFiles.CheckDirectory(value, BaseDirectory));
    }

    [Fact]
    public void A_path_that_is_too_long_has_a_message_on_windows()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Another system accepts this path.");

        Assert.NotNull(ReportFiles.CheckDirectory(new string('a', 40000), BaseDirectory));
    }

    [Fact]
    public void A_base_directory_that_is_not_a_full_path_gives_a_message_and_does_not_throw()
    {
        // A current directory that is not a full path cannot be used as the base: the check says so instead of throwing.
        Assert.NotNull(ReportFiles.CheckDirectory("reports", "relative-base"));
    }

    private static FakeWriter FailingWriter(string message, string fileName = "a.txt", Action? before = null) =>
        new("alpha", fileName, async (stream, token) =>
        {
            await stream.WriteAsync("partial"u8.ToArray(), token);
            await stream.FlushAsync(token);
            before?.Invoke();
            throw new IOException(message);
        });

    private sealed class FakeWriter(string format, string fileName, Func<Stream, CancellationToken, Task>? body = null) : ReportWriter
    {
        public override string Format => format;

        public override string DefaultFileName => fileName;

        protected override Task WriteCoreAsync(ScanReport report, Stream output, CancellationToken cancellationToken) =>
            body is null ? output.WriteAsync("content"u8.ToArray(), cancellationToken).AsTask() : body(output, cancellationToken);
    }


    [Fact]
    public async Task A_cancellation_after_the_engine_returned_writes_no_report_and_prints_no_result()
    {
        using var directory = new TempDirectory();
        using var source = new CancellationTokenSource();
        var environment = new TestEnvironment();
        environment.Scan.Assets.Add(TestAssets.Vulnerable());
        environment.Use(e => e with { CurrentDirectory = directory.Path, Error = new CancellingWriter(e.Error, source) });

        var exitCode = await environment.RunAsync(source.Token, "scan", "--output", "csv");

        Assert.True(source.IsCancellationRequested);
        Assert.Equal(ExitCodes.Cancelled, exitCode);
        Assert.Empty(environment.OutText);
        Assert.Empty(directory.Files());
    }

    // Cancels the token when the last progress line is written, which is after the work of the engine is done.
    private sealed class CancellingWriter(TextWriter inner, CancellationTokenSource source) : TextWriter
    {
        public override System.Text.Encoding Encoding => inner.Encoding;

        public override void WriteLine(string? value)
        {
            inner.WriteLine(value);
            if (value is not null && value.StartsWith("[1/1]", StringComparison.Ordinal))
            {
                source.Cancel();
            }
        }
    }


    private const string DeviceMessage = "the directory holds a name that Windows reserves for a device.";

    [Theory]
    [InlineData("CON")]
    [InlineData("con")]
    [InlineData("NUL")]
    [InlineData("x\\NUL\\y")]
    [InlineData("x/aux")]
    [InlineData("CON.txt")]
    [InlineData("x\\con.txt")]
    [InlineData("COM1")]
    [InlineData("LPT9")]
    [InlineData("C:\\CON")]
    [InlineData("\\\\?\\C:\\CON")]
    [InlineData("nul ")]
    [InlineData("CONIN$")]
    [InlineData("PRN")]
    [InlineData("conout$")]
    [InlineData("COM0")]
    [InlineData("lpt0")]
    public void A_path_with_a_device_name_in_a_segment_is_refused_on_windows(string value)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Another system accepts this path.");

        Assert.Equal(DeviceMessage, ReportFiles.CheckDirectory(value, BaseDirectory));
    }

    [Theory]
    [InlineData("CONSOLE")]
    [InlineData("x\\COM10")]
    [InlineData("nulls")]
    [InlineData("reports\\icon")]
    [InlineData("a.con")]
    [InlineData("COMA")]
    [InlineData("LPT")]
    [InlineData("C:\\reports\\x.nul")]
    public void A_path_without_a_device_name_is_accepted_on_windows(string value)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Another system reads these as ordinary names.");

        Assert.Null(ReportFiles.CheckDirectory(value, BaseDirectory));
    }

    [Theory]
    [InlineData("\\\\.\\C:\\reports")]
    [InlineData("C:")]
    [InlineData("C:reports")]
    public void The_prefix_and_the_drive_of_a_windows_path_are_not_part_of_a_name(string value)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Another system reads these as names.");

        Assert.Null(ReportFiles.CheckDirectory(value, BaseDirectory));
    }

    [Theory]
    [InlineData("1:")]
    [InlineData("1:\\x")]
    public void A_digit_is_not_a_drive_letter_in_a_windows_path(string value)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Another system accepts this path.");

        Assert.Equal("the directory holds a character that a path cannot hold.", ReportFiles.CheckDirectory(value, BaseDirectory));
    }

    [Fact]
    public async Task An_out_with_a_device_name_is_refused_when_the_command_line_is_parsed()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Another system accepts this path.");
        using var directory = new TempDirectory();
        var environment = new TestEnvironment();
        environment.Use(e => e with { CurrentDirectory = directory.Path });

        var exitCode = await environment.RunAsync("scan", "--quiet", "--output", "csv", "--out", "x\\NUL\\y");

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Equal(0, environment.EnginesCreated);
        Assert.Empty(environment.OutText);
        Assert.Equal(["Invalid value 'x\\NUL\\y' for option '--out': " + DeviceMessage], environment.ErrorLines);
        Assert.False(Directory.Exists(directory.Path));
    }

    [Fact]
    public async Task The_whole_line_for_an_out_that_is_empty_is_pinned()
    {
        using var directory = new TempDirectory();
        var environment = new TestEnvironment();
        environment.Use(e => e with { CurrentDirectory = directory.Path });

        await environment.RunAsync("scan", "--quiet", "--output", "csv", "--out", string.Empty);

        Assert.Equal(["Invalid value '' for option '--out': the directory is empty."], environment.ErrorLines);
    }

    [Fact]
    public async Task The_whole_line_for_an_out_with_a_character_that_a_path_cannot_hold_is_pinned()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Another system accepts this path.");
        using var directory = new TempDirectory();
        var environment = new TestEnvironment();
        environment.Use(e => e with { CurrentDirectory = directory.Path });

        await environment.RunAsync("scan", "--quiet", "--output", "csv", "--out", "a*b");

        Assert.Equal(["Invalid value 'a*b' for option '--out': the directory holds a character that a path cannot hold."], environment.ErrorLines);
    }

    // A path that is not valid is hard to provoke from the command line (a value that is too long is cut when it is printed); a base directory that is not a full path is the pure way.
    [Fact]
    public void The_text_for_a_path_that_is_not_valid_is_pinned()
    {
        Assert.Equal("the directory is not a valid path.", ReportFiles.CheckDirectory("reports", "relative-base"));
    }

    [Fact]
    public void The_text_for_a_directory_with_a_nul_is_pinned()
    {
        Assert.Equal("the directory holds a character that a path cannot hold.", ReportFiles.CheckDirectory("a\0b", BaseDirectory));
    }
}

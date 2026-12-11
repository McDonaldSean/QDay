// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.CommandLine;

using Microsoft.Extensions.Logging;

using QDay.Core.Scanning;

namespace QDay.Cli.Tests;

public class StreamTests
{
    private static void Log(AnalyzerContext context, LogLevel level, string message) => context.Logger.Log(level, 0, message, null, static (state, _) => state);

    [Fact]
    public async Task Progress_goes_to_standard_error_and_never_to_standard_output()
    {
        var environment = new TestEnvironment();
        environment.Scan.Assets.Add(TestAssets.Safe());

        await environment.RunAsync("scan");

        Assert.Equal(["[1/1] vault Vault One: fake.analyzer"], environment.ErrorLines);
        Assert.DoesNotContain("[1/1]", environment.OutText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_progress_line_names_the_scope_id_when_the_scope_has_no_display_name()
    {
        var environment = new TestEnvironment();
        environment.Scan.Scopes[0] = new ScanScopeBuilder("fake", "vault", "scope-without-name", null).Build();

        await environment.RunAsync("scan");

        Assert.Equal(["[1/1] vault scope-without-name: fake.analyzer"], environment.ErrorLines);
    }

    [Fact]
    public async Task There_is_one_progress_line_for_each_finished_pair_with_a_rising_count()
    {
        var environment = new TestEnvironment();
        environment.Scan.Scopes.Add(new ScanScopeBuilder("fake", "vault", "scope-2", "Vault Two").Build());
        environment.Scan.Scopes.Add(new ScanScopeBuilder("fake", "vault", "scope-3", "Vault Three").Build());

        await environment.RunAsync("scan");

        var lines = environment.ErrorLines;
        Assert.Equal(3, lines.Length);
        Assert.StartsWith("[1/3] vault ", lines[0], StringComparison.Ordinal);
        Assert.StartsWith("[2/3] vault ", lines[1], StringComparison.Ordinal);
        Assert.StartsWith("[3/3] vault ", lines[2], StringComparison.Ordinal);
        Assert.Equal(["Vault One", "Vault Three", "Vault Two"], lines.Select(line => line[(line.IndexOf("vault ", StringComparison.Ordinal) + 6)..line.LastIndexOf(": fake.analyzer", StringComparison.Ordinal)]).Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task A_scope_with_two_analyzers_has_two_progress_lines_that_the_analyzer_tells_apart()
    {
        var environment = new TestEnvironment();
        environment.Scan.SecondAnalyzerId = "fake.second";

        await environment.RunAsync("scan");

        // Which pair finishes first is not fixed; the counts rise and the two lines name the two analyzers.
        var lines = environment.ErrorLines;
        Assert.Equal(2, lines.Length);
        Assert.StartsWith("[1/2] vault Vault One: ", lines[0], StringComparison.Ordinal);
        Assert.StartsWith("[2/2] vault Vault One: ", lines[1], StringComparison.Ordinal);
        Assert.Equal(["fake.analyzer", "fake.second"], lines.Select(line => line[(line.IndexOf(": ", StringComparison.Ordinal) + 2)..]).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void A_progress_report_without_an_analyzer_gives_the_line_as_before_and_an_analyzer_is_sanitized()
    {
        var scope = new ScanScopeBuilder("fake", "vault", "scope-1", "Vault One").Build();
        var written = new StringWriter { NewLine = "\n" };
        var progress = new ProgressLines(new LineWriter(written));

        progress.Report(new QDay.Core.Scanning.ScanProgress { Scope = scope, PairsCompleted = 1, PairsTotal = 2, ResourcesSkipped = 0, AssetsFound = 0 });
        progress.Report(new QDay.Core.Scanning.ScanProgress { Scope = scope, AnalyzerId = "bad\u001b[31m\r\nid", PairsCompleted = 2, PairsTotal = 2, ResourcesSkipped = 0, AssetsFound = 0 });

        var lines = written.ToString().TrimEnd('\n').Split('\n');
        Assert.Equal("[1/2] vault Vault One", lines[0]);
        Assert.Equal(2, lines.Length);
        Assert.StartsWith("[2/2] vault Vault One: bad", lines[1], StringComparison.Ordinal);
        Assert.DoesNotContain('\u001b', lines[1]);
        Assert.DoesNotContain('\r', lines[1]);
    }

    [Fact]
    public async Task Quiet_gives_an_empty_standard_error_for_a_clean_scan()
    {
        var environment = new TestEnvironment();
        environment.Scan.Assets.Add(TestAssets.Safe());

        var exitCode = await environment.RunAsync("scan", "--quiet");

        Assert.Equal(0, exitCode);
        Assert.Empty(environment.ErrorText);
        Assert.NotEmpty(environment.OutText);
    }

    [Fact]
    public async Task A_warning_of_the_analyzer_appears_on_standard_error_without_quiet_and_never_on_standard_output()
    {
        var environment = new TestEnvironment();
        environment.Scan.Before = context => Log(context, LogLevel.Warning, "something odd");

        await environment.RunAsync("scan");

        Assert.Contains("warn: something odd", environment.ErrorLines);
        Assert.DoesNotContain("something odd", environment.OutText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Quiet_leaves_out_the_warning()
    {
        var environment = new TestEnvironment();
        environment.Scan.Before = context => Log(context, LogLevel.Warning, "something odd");

        await environment.RunAsync("scan", "--quiet");

        Assert.Empty(environment.ErrorText);
    }

    [Fact]
    public async Task An_information_line_appears_only_with_verbose()
    {
        var withoutVerbose = new TestEnvironment();
        withoutVerbose.Scan.Before = context => Log(context, LogLevel.Information, "for the curious");
        var withVerbose = new TestEnvironment();
        withVerbose.Scan.Before = context => Log(context, LogLevel.Information, "for the curious");

        await withoutVerbose.RunAsync("scan");
        await withVerbose.RunAsync("scan", "--verbose");

        Assert.DoesNotContain("for the curious", withoutVerbose.ErrorText, StringComparison.Ordinal);
        Assert.Contains("info: for the curious", withVerbose.ErrorLines);
        Assert.DoesNotContain("for the curious", withVerbose.OutText, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(LogLevel.Warning, "warn")]
    [InlineData(LogLevel.Error, "error")]
    [InlineData(LogLevel.Critical, "crit")]
    public async Task Each_level_has_its_word(LogLevel level, string word)
    {
        var quiet = new TestEnvironment();
        quiet.Scan.Before = context => Log(context, level, "text");
        var loud = new TestEnvironment();
        loud.Scan.Before = context => Log(context, level, "text");

        await quiet.RunAsync("scan", "--quiet");
        await loud.RunAsync("scan");

        Assert.Empty(quiet.ErrorText);
        Assert.Contains(word + ": text", loud.ErrorLines);
    }

    [Fact]
    public async Task A_log_entry_never_writes_its_exception()
    {
        var environment = new TestEnvironment();
        environment.Scan.Before = context => context.Logger.Log(LogLevel.Warning, 0, "failed", new InvalidOperationException("secret exception text"), static (state, _) => state);

        await environment.RunAsync("scan");

        Assert.Contains("warn: failed", environment.ErrorLines);
        Assert.DoesNotContain("secret exception text", environment.ErrorText, StringComparison.Ordinal);
        Assert.DoesNotContain("InvalidOperationException", environment.ErrorText, StringComparison.Ordinal);
        Assert.DoesNotContain(" at ", environment.ErrorText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_analyzer_that_fails_logs_its_error_on_standard_error_and_the_scan_is_partial()
    {
        var environment = new TestEnvironment();
        environment.Scan.Assets.Add(TestAssets.Safe());
        environment.Scan.Throw = new InvalidOperationException("analyzer broke");

        var exitCode = await environment.RunAsync("scan");

        Assert.Equal(ExitCodes.IncompleteScan, exitCode);
        Assert.Contains(environment.ErrorLines, line => line.StartsWith("warn: ", StringComparison.Ordinal) || line.StartsWith("error: ", StringComparison.Ordinal));
        Assert.DoesNotContain("analyzer broke", environment.OutText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Verbose_shows_information_and_warnings_but_not_debug()
    {
        var environment = new TestEnvironment();
        environment.Scan.Before = context =>
        {
            context.Logger.Log(LogLevel.Debug, 0, "debug text", null, static (s, _) => s);
            context.Logger.Log(LogLevel.Warning, 0, "warn text", null, static (s, _) => s);
        };

        await environment.RunAsync("scan", "--verbose");

        Assert.Contains("warn: warn text", environment.ErrorLines);
        Assert.DoesNotContain("debug text", environment.ErrorText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_formatter_that_includes_the_exception_does_not_leak_it()
    {
        var environment = new TestEnvironment();
        environment.Scan.Before = context => context.Logger.Log(LogLevel.Warning, 0, "failed", new InvalidOperationException("secret exception text"), static (s, e) => s + " " + e?.Message);

        await environment.RunAsync("scan");

        Assert.DoesNotContain("secret exception text", environment.ErrorText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_log_entry_of_level_none_is_not_written()
    {
        var environment = new TestEnvironment();
        environment.Scan.Before = context => context.Logger.Log(LogLevel.None, 0, "none text", null, static (s, _) => s);

        await environment.RunAsync("scan");

        Assert.DoesNotContain("none text", environment.ErrorText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_log_line_a_progress_line_and_an_error_line_all_go_through_the_one_writer_the_command_is_given()
    {
        // Two writers of lines over one text writer would have a lock each and could mix their lines. The command is given the one writer of the invocation, so a text
        // writer that the environment holds but the command was not given stays empty: nothing may make a writer of its own over it.
        var environment = new TestEnvironment();
        environment.Scan.Before = context => Log(context, LogLevel.Warning, "a warning");
        var given = new StringWriter { NewLine = "\n" };

        var exitCode = await ScanCommand.RunAsync(new ScanSettings(), environment.Environment, new LineWriter(given), TestContext.Current.CancellationToken);

        Assert.Equal(ExitCodes.Success, exitCode);
        Assert.Equal(["warn: a warning", "[1/1] vault Vault One: fake.analyzer"], given.ToString().TrimEnd('\n').Split('\n'));
        Assert.Empty(environment.ErrorText);
    }

    [Fact]
    public async Task An_error_line_of_a_scan_goes_through_the_writer_the_command_is_given()
    {
        var environment = new TestEnvironment();
        environment.EngineFunctionThrows = new ArgumentException("The options are not valid.");
        var given = new StringWriter { NewLine = "\n" };

        var exitCode = await ScanCommand.RunAsync(new ScanSettings(), environment.Environment, new LineWriter(given), TestContext.Current.CancellationToken);

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Equal("The options are not valid.\n", given.ToString());
        Assert.Empty(environment.ErrorText);
    }

    [Fact]
    public async Task The_root_command_hands_the_one_writer_it_is_given_to_scan_and_to_permissions()
    {
        var scan = new TestEnvironment();
        scan.Scan.Before = context => Log(context, LogLevel.Warning, "a warning");
        var scanLines = new StringWriter { NewLine = "\n" };
        var permissions = new TestEnvironment();
        permissions.EngineFunctionThrows = new ArgumentException("The options are not valid.");
        var permissionLines = new StringWriter { NewLine = "\n" };

        var scanExit = await QDayCommandLine.Create(scan.Environment, new LineWriter(scanLines)).Parse(["scan"]).InvokeAsync(new InvocationConfiguration { Output = scan.Out, Error = scan.Error }, TestContext.Current.CancellationToken);
        var permissionsExit = await QDayCommandLine.Create(permissions.Environment, new LineWriter(permissionLines)).Parse(["permissions"]).InvokeAsync(new InvocationConfiguration { Output = permissions.Out, Error = permissions.Error }, TestContext.Current.CancellationToken);

        Assert.Equal(ExitCodes.Success, scanExit);
        Assert.Equal(["warn: a warning", "[1/1] vault Vault One: fake.analyzer"], scanLines.ToString().TrimEnd('\n').Split('\n'));
        Assert.Empty(scan.ErrorText);
        Assert.Equal(ExitCodes.Failed, permissionsExit);
        Assert.Equal("The options are not valid.\n", permissionLines.ToString());
        Assert.Empty(permissions.ErrorText);
    }


    [Fact]
    public void A_line_writer_keeps_every_line_whole_when_many_threads_write_at_once()
    {
        const int threads = 16;
        const int linesPerThread = 500;
        var target = new UnsynchronizedSplitWriter();
        var writer = new LineWriter(target);
        var failures = new System.Collections.Concurrent.ConcurrentBag<Exception>();
        var expected = new List<string>();
        using var barrier = new Barrier(threads);
        var workers = new List<Thread>();
        for (var t = 0; t < threads; t++)
        {
            var thread = t;
            var lines = Enumerable.Range(0, linesPerThread).Select(i => $"thread-{thread:D2}-line-{i:D4}-" + new string('x', 24)).ToArray();
            expected.AddRange(lines);
            workers.Add(new Thread(() =>
            {
                try
                {
                    barrier.SignalAndWait();
                    foreach (var line in lines)
                    {
                        writer.WriteLine(line);
                    }
                }
                catch (Exception ex)
                {
                    failures.Add(ex);
                }
            }));
        }

        foreach (var worker in workers)
        {
            worker.Start();
        }

        foreach (var worker in workers)
        {
            worker.Join();
        }

        Assert.Empty(failures);
        var written = target.Text.TrimEnd('\n').Split('\n');
        Assert.Equal(threads * linesPerThread, written.Length);
        var notWritten = expected.Except(written, StringComparer.Ordinal).Count();
        var notExpected = written.Except(expected, StringComparer.Ordinal).Count();
        Assert.Equal(0, notWritten);
        Assert.Equal(0, notExpected);
    }

    // A writer that is not synchronized and that appends a line in three steps with a yield between them, so that a second writer can get in between if nothing keeps them apart.
    private sealed class UnsynchronizedSplitWriter : TextWriter
    {
        private readonly System.Text.StringBuilder _text = new();

        public override System.Text.Encoding Encoding => System.Text.Encoding.ASCII;

        public string Text => _text.ToString();

        public override void WriteLine(string? value)
        {
            var text = value ?? string.Empty;
            var half = text.Length / 2;
            _text.Append(text, 0, half);
            Thread.Yield();
            _text.Append(text, half, text.Length - half);
            Thread.Yield();
            _text.Append('\n');
        }
    }
}

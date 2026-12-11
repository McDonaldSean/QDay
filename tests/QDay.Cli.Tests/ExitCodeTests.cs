// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Algorithms;
using QDay.Core.Model;
using QDay.Core.Scanning;

namespace QDay.Cli.Tests;

public class ExitCodeTests
{
    private static TestEnvironment Complete(params CryptoAsset[] assets)
    {
        var environment = new TestEnvironment();
        environment.Scan.Assets.AddRange(assets);
        return environment;
    }

    [Fact]
    public async Task A_complete_scan_without_fail_on_exits_with_0_even_with_a_critical_finding()
    {
        var environment = Complete(TestAssets.RootCertificate());

        var exitCode = await environment.RunAsync("scan", "--quiet");

        Assert.Equal(0, exitCode);
        Assert.Contains("critical 1", environment.OutText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Fail_on_high_with_a_critical_finding_exits_with_1()
    {
        var environment = Complete(TestAssets.RootCertificate());

        var exitCode = await environment.RunAsync("scan", "--quiet", "--fail-on", "high");

        Assert.Equal(1, exitCode);
    }

    [Fact]
    public async Task Fail_on_high_with_only_medium_findings_exits_with_0()
    {
        // An RSA key that is only a public key scores 50: medium.
        var medium = TestAssets.Key("medium-1", "plain-key", TestAssets.Use(AlgorithmCatalog.Rsa(2048), AlgorithmRole.PublicKey));
        var environment = Complete(medium);

        var exitCode = await environment.RunAsync("scan", "--quiet", "--fail-on", "high");

        Assert.Equal(0, exitCode);
        Assert.Contains("medium 1", environment.OutText, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("critical", 0)]
    [InlineData("high", 1)]
    [InlineData("HIGH", 1)]
    [InlineData("medium", 1)]
    [InlineData("low", 1)]
    [InlineData("info", 1)]
    public async Task Fail_on_exits_with_1_only_when_a_finding_has_that_priority_or_a_higher_one(string priority, int expected)
    {
        // The RSA wrapping key scores 70: high.
        var environment = Complete(TestAssets.Vulnerable());

        var exitCode = await environment.RunAsync("scan", "--quiet", "--fail-on", priority);

        Assert.Equal(expected, exitCode);
    }

    private static readonly string[] Priorities = ["info", "low", "medium", "high", "critical"];

    private static CryptoAsset ForPriority(string priority) => priority switch
    {
        "info" => TestAssets.Key("info-1", "info-key", TestAssets.Use(TestAssets.Named("X25519MLKEM768"), AlgorithmRole.PublicKey)),
        "low" => TestAssets.Unknown(),
        "medium" => TestAssets.Key("medium-1", "medium-key", TestAssets.Use(AlgorithmCatalog.Rsa(2048), AlgorithmRole.PublicKey)),
        "high" => TestAssets.Vulnerable(),
        _ => TestAssets.RootCertificate(),
    };

    public static TheoryData<string, string, int> FailOnMatrix()
    {
        var data = new TheoryData<string, string, int>();
        for (var f = 0; f < Priorities.Length; f++)
        {
            for (var t = 0; t < Priorities.Length; t++)
            {
                data.Add(Priorities[f], Priorities[t], f >= t ? 1 : 0);
            }
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(FailOnMatrix))]
    public async Task Fail_on_exits_with_1_exactly_when_the_finding_has_the_threshold_priority_or_higher(string findingPriority, string threshold, int expected)
    {
        var environment = Complete(ForPriority(findingPriority));

        var exitCode = await environment.RunAsync("scan", "--quiet", "--fail-on", threshold);

        Assert.Contains(findingPriority + " 1", environment.OutLines[4], StringComparison.Ordinal);
        Assert.Equal(expected, exitCode);
    }

    [Fact]
    public async Task A_partial_scan_exits_with_2()
    {
        var environment = Complete(TestAssets.Safe());
        environment.Scan.Skipped.Add(TestAssets.Skipped("/fake/skipped"));

        var exitCode = await environment.RunAsync("scan", "--quiet");

        Assert.Equal(2, exitCode);
        Assert.Contains("Scan status: Partial", environment.OutText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_scan_that_read_nothing_exits_with_2()
    {
        var environment = new TestEnvironment();
        environment.Scan.Scopes.Clear();

        var exitCode = await environment.RunAsync("scan", "--quiet");

        Assert.Equal(2, exitCode);
        Assert.Contains("Scan status: NothingScanned", environment.OutText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_partial_scan_with_a_finding_at_the_threshold_exits_with_1()
    {
        var environment = Complete(TestAssets.Vulnerable());
        environment.Scan.Skipped.Add(TestAssets.Skipped("/fake/skipped"));

        var exitCode = await environment.RunAsync("scan", "--quiet", "--fail-on", "high");

        Assert.Equal(1, exitCode);
        Assert.Contains("Scan status: Partial", environment.OutText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_partial_scan_without_a_finding_at_the_threshold_exits_with_2()
    {
        var environment = Complete(TestAssets.Vulnerable());
        environment.Scan.Skipped.Add(TestAssets.Skipped("/fake/skipped"));

        var exitCode = await environment.RunAsync("scan", "--quiet", "--fail-on", "critical");

        Assert.Equal(2, exitCode);
    }

    [Fact]
    public async Task An_unresolved_target_makes_the_scan_incomplete_and_exits_with_2()
    {
        var environment = Complete(TestAssets.Safe());
        environment.Scan.Unresolved.Add(TestAssets.Unresolved("/subscriptions/none"));

        var exitCode = await environment.RunAsync("scan", "--quiet");

        Assert.Equal(2, exitCode);
    }

    [Fact]
    public async Task The_read_only_guard_stopping_the_scan_exits_with_3_and_says_nothing_was_changed()
    {
        var environment = new TestEnvironment();
        environment.Scan.Throw = new ScanIntegrityException("A request was refused.");

        var exitCode = await environment.RunAsync("scan");

        Assert.Equal(3, exitCode);
        Assert.Contains("The scan was stopped: A request was refused.", environment.ErrorLines);
        Assert.Contains("Nothing was changed.", environment.ErrorLines);
        Assert.Empty(environment.OutText);
    }

    [Fact]
    public async Task The_message_of_the_read_only_guard_is_cut_only_at_2000_characters()
    {
        var environment = new TestEnvironment();
        environment.Scan.Throw = new ScanIntegrityException(new string('g', 1500));

        var exitCode = await environment.RunAsync("scan");

        Assert.Equal(3, exitCode);
        Assert.Equal("The scan was stopped: " + new string('g', 1500), environment.ErrorLines[0]);
    }

    [Fact]
    public async Task The_message_of_the_read_only_guard_is_cut_at_2000_characters_with_three_dots()
    {
        var environment = new TestEnvironment();
        environment.Scan.Throw = new ScanIntegrityException(new string('g', 2500));

        await environment.RunAsync("scan");

        Assert.Equal("The scan was stopped: " + new string('g', 1997) + "...", environment.ErrorLines[0]);
    }

    [Fact]
    public async Task The_message_of_the_read_only_guard_is_sanitized()
    {
        var environment = new TestEnvironment();
        environment.Scan.Throw = new ScanIntegrityException("refused \u001b[31m\u202E\r\nGET https://example.invalid/");

        var exitCode = await environment.RunAsync("scan");

        Assert.Equal(3, exitCode);
        Assert.Equal("The scan was stopped: refused ?[31m???GET https://example.invalid/", environment.ErrorLines[0]);
        Assert.Equal(2, environment.ErrorLines.Length);
    }

    [Fact]
    public async Task The_message_of_invalid_settings_is_not_cut_at_200_characters()
    {
        var environment = new TestEnvironment();
        environment.EngineFunctionThrows = new ArgumentException(new string('s', 900));

        await environment.RunAsync("scan");

        Assert.Equal(new string('s', 900), environment.ErrorLines[0]);
    }

    [Fact]
    public async Task The_message_of_invalid_settings_does_not_end_with_the_name_of_a_library_parameter()
    {
        var environment = new TestEnvironment();
        environment.EngineFunctionThrows = new ArgumentException("The vault does not belong to the cloud.", "targets");

        var exitCode = await environment.RunAsync("scan");

        Assert.Equal(3, exitCode);
        Assert.Equal(["The vault does not belong to the cloud."], environment.ErrorLines);
    }

    [Fact]
    public async Task The_message_of_invalid_settings_is_sanitized()
    {
        var environment = new TestEnvironment();
        environment.EngineFunctionThrows = new ArgumentException("bad \u001b[31msetting\r\n");

        var exitCode = await environment.RunAsync("scan");

        Assert.Equal(3, exitCode);
        Assert.DoesNotContain('\u001b', environment.ErrorText);
        Assert.DoesNotContain('\r', environment.ErrorText);
        Assert.StartsWith("bad ?[31msetting??", environment.ErrorLines[0], StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_failing_standard_output_gives_exit_code_3_and_not_the_exit_code_of_the_library()
    {
        // The library's own handler for an exception in a command returns 1, which the tool keeps for "findings reached --fail-on".
        var environment = new TestEnvironment();
        environment.Use(e => e with { Out = new ThrowingWriter() });

        var exitCode = await environment.RunAsync("--version");

        Assert.Equal(3, exitCode);
        Assert.Equal(["Unexpected error: IOException"], environment.ErrorLines);
    }

    [Fact]
    public async Task A_failing_standard_output_gives_exit_code_3_for_a_scan_too()
    {
        var environment = new TestEnvironment();
        environment.Scan.Assets.Add(TestAssets.Safe());
        environment.Use(e => e with { Out = new ThrowingWriter() });

        var exitCode = await environment.RunAsync("scan", "--quiet");

        Assert.Equal(3, exitCode);
        Assert.Equal(["Unexpected error: IOException"], environment.ErrorLines);
    }

    private sealed class ThrowingWriter : TextWriter
    {
        public override System.Text.Encoding Encoding => System.Text.Encoding.ASCII;

        public override void Write(char value) => throw new IOException("The pipe is closed.");

        public override void Write(string? value) => throw new IOException("The pipe is closed.");

        public override void WriteLine(string? value) => throw new IOException("The pipe is closed.");
    }

    [Fact]
    public async Task A_cancelled_token_exits_with_130_and_prints_no_result()
    {
        var environment = new TestEnvironment();
        using var source = new CancellationTokenSource();
        environment.Scan.Before = _ => source.Cancel();

        var exitCode = await environment.RunAsync(source.Token, "scan", "--quiet");

        Assert.Equal(130, exitCode);
        Assert.Equal(["Cancelled."], environment.ErrorLines);
        Assert.Empty(environment.OutText);
    }

    [Fact]
    public async Task An_operation_cancelled_exception_without_a_cancelled_token_is_an_unexpected_error_and_not_a_cancellation()
    {
        var environment = new TestEnvironment();
        environment.EngineFunctionThrows = new OperationCanceledException("a timeout, not Ctrl+C");

        var exitCode = await environment.RunAsync("scan", "--quiet");

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Equal(["Unexpected error: OperationCanceledException"], environment.ErrorLines);
    }

    [Fact]
    public async Task A_pre_cancelled_token_gives_130_for_a_scan()
    {
        var environment = new TestEnvironment();
        using var source = new CancellationTokenSource();
        await source.CancelAsync();

        var exitCode = await environment.RunAsync(source.Token, "scan", "--quiet");

        Assert.Equal(ExitCodes.Cancelled, exitCode);
        Assert.Empty(environment.OutText);
    }

    [Theory]
    [InlineData("--version")]
    [InlineData("permissions")]
    [InlineData("--help")]
    public async Task A_pre_cancelled_token_does_not_change_the_exit_code_of_a_command_that_does_not_scan(string argument)
    {
        var environment = new TestEnvironment();
        using var source = new CancellationTokenSource();
        await source.CancelAsync();

        var exitCode = await environment.RunAsync(source.Token, argument);

        Assert.Equal(0, exitCode);
    }

    [Fact]
    public async Task A_cancellation_that_arrives_while_the_result_is_printed_does_not_change_the_exit_code_and_the_whole_result_is_printed()
    {
        // Once the engine has returned and every report file is in place, the scan is over: the result is printed and the exit code is the normal one.
        using var source = new CancellationTokenSource();
        var environment = Complete(TestAssets.Vulnerable());
        environment.Scan.Skipped.Add(TestAssets.Skipped("/fake/skipped"));
        var printed = new CancellingWriter(source);
        environment.Use(e => e with { Out = printed });

        var exitCode = await environment.RunAsync(source.Token, "scan", "--quiet", "--fail-on", "high");

        Assert.True(source.IsCancellationRequested);
        Assert.Equal(ExitCodes.FindingsAtThreshold, exitCode);
        Assert.Empty(environment.ErrorText);
        Assert.Equal("QDay " + TestEnvironment.Version, printed.Lines[0]);
        Assert.Contains("Findings: 1", printed.Lines[3], StringComparison.Ordinal);
        Assert.StartsWith("The scan is incomplete", printed.Lines[^1], StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_cancellation_that_arrives_while_the_result_is_printed_leaves_the_exit_code_of_an_incomplete_scan()
    {
        using var source = new CancellationTokenSource();
        var environment = Complete(TestAssets.Safe());
        environment.Scan.Skipped.Add(TestAssets.Skipped("/fake/skipped"));
        environment.Use(e => e with { Out = new CancellingWriter(source) });

        var exitCode = await environment.RunAsync(source.Token, "scan", "--quiet");

        Assert.Equal(ExitCodes.IncompleteScan, exitCode);
    }

    [Fact]
    public async Task A_report_writer_that_finishes_although_the_token_was_cancelled_gives_the_normal_exit_code_and_the_result_with_its_file()
    {
        // A writer that ignores a cancellation and completes has written a whole report: the file is in place, so the scan is over.
        using var directory = new TempDirectory();
        using var source = new CancellationTokenSource();
        var environment = Complete(TestAssets.Vulnerable());
        environment.Use(e => e with { ReportWriters = [new CompletingWriter(source)] });

        var exitCode = await environment.RunAsync(source.Token, "scan", "--quiet", "--output", "alpha", "--out", directory.Path, "--fail-on", "high");

        Assert.True(source.IsCancellationRequested);
        Assert.Equal(ExitCodes.FindingsAtThreshold, exitCode);
        Assert.Empty(environment.ErrorText);
        Assert.Equal(["a.txt"], directory.Files());
        Assert.Equal(["Reports:", "  " + Path.GetFullPath(directory.Combine("a.txt"))], environment.OutLines.SkipWhile(line => line != "Reports:").Take(2));
    }

    [Fact]
    public async Task A_cancellation_that_the_engine_notices_gives_130_even_though_a_report_was_asked_for()
    {
        using var directory = new TempDirectory();
        using var source = new CancellationTokenSource();
        var environment = Complete(TestAssets.Vulnerable());
        environment.Scan.Before = _ => source.Cancel();

        var exitCode = await environment.RunAsync(source.Token, "scan", "--quiet", "--output", "csv", "--out", directory.Path);

        Assert.Equal(ExitCodes.Cancelled, exitCode);
        Assert.Empty(directory.Files());
        Assert.Empty(environment.OutText);
    }

    private sealed class CancellingWriter(CancellationTokenSource source) : TextWriter
    {
        private readonly StringWriter _inner = new() { NewLine = "\n" };

        public override System.Text.Encoding Encoding => System.Text.Encoding.ASCII;

        public string[] Lines => _inner.ToString().TrimEnd('\n').Split('\n');

        public override void Write(char value) => _inner.Write(value);

        public override void Write(string? value) => _inner.Write(value);

        public override void WriteLine(string? value)
        {
            source.Cancel();
            _inner.WriteLine(value);
        }
    }

    private sealed class CompletingWriter(CancellationTokenSource source) : QDay.Reporting.ReportWriter
    {
        public override string Format => "alpha";

        public override string DefaultFileName => "a.txt";

        protected override async Task WriteCoreAsync(QDay.Reporting.ScanReport report, Stream output, CancellationToken cancellationToken)
        {
            await source.CancelAsync();
            await output.WriteAsync("whole report"u8.ToArray(), CancellationToken.None);
        }
    }

    [Fact]
    public async Task An_unexpected_exception_from_the_engine_function_exits_with_3_and_names_only_the_type()
    {
        var environment = new TestEnvironment();
        environment.EngineFunctionThrows = new InvalidOperationException("secret detail");

        var exitCode = await environment.RunAsync("scan");

        Assert.Equal(3, exitCode);
        Assert.Equal(["Unexpected error: InvalidOperationException"], environment.ErrorLines);
        Assert.Empty(environment.OutText);
    }

    [Fact]
    public async Task The_verbose_message_of_an_unexpected_error_is_cut_only_at_2000_characters()
    {
        var environment = new TestEnvironment();
        environment.EngineFunctionThrows = new InvalidOperationException(new string('d', 1200));

        await environment.RunAsync("scan", "--verbose");

        Assert.Equal(new string('d', 1200), environment.ErrorLines[1]);
    }

    [Fact]
    public async Task An_unexpected_exception_shows_its_sanitized_message_with_verbose()
    {
        var environment = new TestEnvironment();
        environment.EngineFunctionThrows = new InvalidOperationException("detail\u001b[31m here");

        var exitCode = await environment.RunAsync("scan", "--verbose");

        Assert.Equal(3, exitCode);
        Assert.Equal(["Unexpected error: InvalidOperationException", "detail?[31m here"], environment.ErrorLines);
    }

    [Fact]
    public async Task Help_version_and_permissions_exit_with_0()
    {
        foreach (var args in new[] { new[] { "--help" }, ["--version"], ["permissions"], ["scan", "--help"] })
        {
            var environment = new TestEnvironment();

            Assert.Equal(0, await environment.RunAsync(args));
        }
    }

    [Fact]
    public void The_exit_codes_are_the_documented_ones()
    {
        Assert.Equal(0, ExitCodes.Success);
        Assert.Equal(1, ExitCodes.FindingsAtThreshold);
        Assert.Equal(2, ExitCodes.IncompleteScan);
        Assert.Equal(3, ExitCodes.Failed);
        Assert.Equal(130, ExitCodes.Cancelled);
    }
}

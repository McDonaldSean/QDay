// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Logging;

using QDay.Azure;
using QDay.Core.Scanning;
using QDay.Reporting;

namespace QDay.Cli.Tests;

/// <summary>An environment whose writers are string writers and whose engine function returns the engine of a <see cref="FakeScan"/>.</summary>
internal sealed class TestEnvironment
{
    public const string Version = "9.9.9-test";

    private readonly Dictionary<string, string> _variables = [];

    public TestEnvironment(FakeScan? scan = null)
    {
        Scan = scan ?? new FakeScan();
        Out = new StringWriter { NewLine = "\n" };
        Error = new StringWriter { NewLine = "\n" };
        Environment = new CliEnvironment
        {
            Out = Out,
            Error = Error,
            CreateEngine = CreateEngine,
            ReportWriters = ReportWriters.All,
            Version = Version,
            CurrentDirectory = System.Environment.CurrentDirectory,
            GetEnvironmentVariable = name => _variables.GetValueOrDefault(name),
        };
    }

    public FakeScan Scan { get; }

    public StringWriter Out { get; }

    public StringWriter Error { get; }

    public CliEnvironment Environment { get; private set; }

    /// <summary>Gets the options of the last engine that was created, or <see langword="null"/> when none was.</summary>
    public AzureScanOptions? Options { get; private set; }

    /// <summary>Gets how many engines were created.</summary>
    public int EnginesCreated { get; private set; }

    /// <summary>Gets or sets an exception that the engine function throws instead of creating an engine.</summary>
    public Exception? EngineFunctionThrows { get; set; }

    public string OutText => Out.ToString();

    public string ErrorText => Error.ToString();

    public string[] OutLines => Lines(OutText);

    public string[] ErrorLines => Lines(ErrorText);

    public void SetVariable(string name, string value) => _variables[name] = value;

    public void Use(Func<CliEnvironment, CliEnvironment> change) => Environment = change(Environment);

    public Task<int> RunAsync(params string[] args) => RunAsync(TestContext.Current.CancellationToken, args);

    public Task<int> RunAsync(CancellationToken cancellationToken, params string[] args) =>
        QDayCommandLine.RunAsync(args, Environment, cancellationToken);

    private static string[] Lines(string text) => text.Length == 0 ? [] : text.TrimEnd('\n').Split('\n');

    private ScanEngine CreateEngine(AzureScanOptions options, ILoggerFactory loggerFactory)
    {
        EnginesCreated++;
        Options = options;
        if (EngineFunctionThrows is not null)
        {
            throw EngineFunctionThrows;
        }

        return Scan.CreateEngine(loggerFactory);
    }
}

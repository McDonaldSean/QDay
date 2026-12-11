// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Logging;

using QDay.Azure;
using QDay.Core.Scanning;
using QDay.Reporting;

namespace QDay.Cli;

/// <summary>What the tool takes from outside the process, so that a test can replace each part of it (with a <see langword="with"/> expression).</summary>
internal sealed record CliEnvironment
{
    /// <summary>Gets the writer for standard output. Only the result of a command goes there, so that it can be piped.</summary>
    public required TextWriter Out { get; init; }

    /// <summary>Gets the writer for standard error: progress, log lines and errors.</summary>
    public required TextWriter Error { get; init; }

    /// <summary>Gets the function that creates the scan engine from the scan options and a logger factory.</summary>
    public required Func<AzureScanOptions, ILoggerFactory, ScanEngine> CreateEngine { get; init; }

    /// <summary>Gets the report writers. The formats that <c>--output</c> accepts are their <see cref="ReportWriter.Format"/> values.</summary>
    public required IReadOnlyList<ReportWriter> ReportWriters { get; init; }

    /// <summary>Gets the version text of the tool.</summary>
    public required string Version { get; init; }

    /// <summary>Gets the directory report files go to when <c>--out</c> is not given.</summary>
    public required string CurrentDirectory { get; init; }

    /// <summary>Gets the function that reads an environment variable; it returns <see langword="null"/> for a variable that is not set.</summary>
    public required Func<string, string?> GetEnvironmentVariable { get; init; }

    /// <summary>Creates the environment of the running process.</summary>
    /// <returns>The real environment.</returns>
    public static CliEnvironment CreateReal() => new()
    {
        Out = Console.Out,
        Error = Console.Error,
        CreateEngine = CreateRealEngine,
        ReportWriters = QDay.Reporting.ReportWriters.All,
        Version = ThisAssembly.AssemblyInformationalVersion,
        CurrentDirectory = Environment.CurrentDirectory,
        GetEnvironmentVariable = Environment.GetEnvironmentVariable,
    };

    private static ScanEngine CreateRealEngine(AzureScanOptions options, ILoggerFactory loggerFactory) =>
        new([new AzureScanProvider(options)], new ScanEngineOptions(), loggerFactory);
}

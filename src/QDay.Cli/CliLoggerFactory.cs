// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Logging;

namespace QDay.Cli;

/// <summary>
/// The tool's own logger factory. It writes one line for each log entry, <c>{level}: {message}</c>, where level is <c>info</c>, <c>warn</c>, <c>error</c> or <c>crit</c>.
/// It never writes an exception object or a stack trace, and every message passes through <see cref="ConsoleText.Sanitize(string?)"/>.
/// </summary>
internal sealed class CliLoggerFactory(LineWriter output, LogLevel minimumLevel) : ILoggerFactory
{
    /// <summary>Creates the factory for a verbosity: nothing for <c>--quiet</c>, Information for <c>--verbose</c>, Warning otherwise.</summary>
    /// <param name="error">The writer for standard error, the one the progress lines and the error lines use as well.</param>
    /// <param name="quiet">Whether <c>--quiet</c> was given.</param>
    /// <param name="verbose">Whether <c>--verbose</c> was given.</param>
    /// <returns>The factory.</returns>
    public static CliLoggerFactory Create(LineWriter error, bool quiet, bool verbose) =>
        new(error, quiet ? LogLevel.None : verbose ? LogLevel.Information : LogLevel.Warning);

    /// <inheritdoc />
    public ILogger CreateLogger(string categoryName) => new CliLogger(output, minimumLevel);

    /// <inheritdoc />
    public void AddProvider(ILoggerProvider provider)
    {
        // The tool has one destination for log lines; a provider that is added is ignored.
    }

    /// <inheritdoc />
    public void Dispose()
    {
    }

    private sealed class CliLogger(LineWriter output, LogLevel minimumLevel) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => minimumLevel != LogLevel.None && logLevel != LogLevel.None && logLevel >= minimumLevel;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (!IsEnabled(logLevel))
            {
                return;
            }

            // The exception is not passed on to the formatter's output: only the message is written, never the exception or its stack trace.
            output.WriteLine(LevelText(logLevel) + ": " + ConsoleText.Sanitize(formatter(state, null)));
        }

        private static string LevelText(LogLevel level) => level switch
        {
            LogLevel.Information => "info",
            LogLevel.Warning => "warn",
            LogLevel.Error => "error",
            LogLevel.Critical => "crit",
            _ => "debug",
        };
    }
}

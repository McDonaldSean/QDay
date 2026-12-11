// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;

using Microsoft.Extensions.Logging;

namespace QDay.Azure.Tests;

/// <summary>One captured log line.</summary>
/// <param name="Category">The logger category.</param>
/// <param name="Level">The level.</param>
/// <param name="Message">The formatted message.</param>
/// <param name="HasException">Whether an exception was attached to the line.</param>
/// <param name="EventId">The numeric ID of the event.</param>
internal sealed record LogEntry(string Category, LogLevel Level, string Message, bool HasException, int EventId = 0);

/// <summary>A logger factory whose loggers capture the level and the formatted message of every line.</summary>
internal sealed class ListLoggerFactory : ILoggerFactory
{
    private readonly ConcurrentQueue<LogEntry> _entries = new();

    /// <summary>Gets every captured line, in the order they were written.</summary>
    public IReadOnlyList<LogEntry> Entries => [.. _entries];

    public ILogger CreateLogger(string categoryName) => new ListLogger(categoryName, _entries);

    public void AddProvider(ILoggerProvider provider)
    {
        // The factory captures everything itself; providers are not used.
    }

    public void Dispose()
    {
    }

    private sealed class ListLogger : ILogger
    {
        private readonly string _category;
        private readonly ConcurrentQueue<LogEntry> _entries;

        public ListLogger(string category, ConcurrentQueue<LogEntry> entries)
        {
            _category = category;
            _entries = entries;
        }

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => logLevel != LogLevel.None;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            ArgumentNullException.ThrowIfNull(formatter);
            _entries.Enqueue(new LogEntry(_category, logLevel, formatter(state, exception), exception is not null, eventId.Id));
        }
    }
}

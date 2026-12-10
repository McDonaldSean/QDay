// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;

namespace QDay.Core.Scanning;

/// <summary>
/// State shared by everything in one <see cref="ScanEngine.RunAsync"/> call: the providers during scope resolution and the analyzers
/// of every (scope, analyzer) pair. Safe to use from several threads.
/// </summary>
public sealed class ScanRunState
{
    private readonly ConcurrentDictionary<object, Lazy<object>> _values = new(ReferenceEqualityComparer.Instance);

    /// <summary>Initializes a new instance of the <see cref="ScanRunState"/> class.</summary>
    public ScanRunState()
    {
    }

    /// <summary>Gets the value stored for a key, creating it with <paramref name="factory"/> when there is none.</summary>
    /// <typeparam name="T">The type of the value.</typeparam>
    /// <param name="key">The key. Keys are compared by reference, so use one shared object (a static field, for example) rather than an equal string built at run time.</param>
    /// <param name="factory">Creates the value. It runs at most once per key, also when several threads ask at the same time; an exception it throws is rethrown to every caller of that key.</param>
    /// <returns>The stored value.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> or <paramref name="factory"/> is <see langword="null"/>.</exception>
    /// <exception cref="InvalidOperationException">The value stored for <paramref name="key"/> is not a <typeparamref name="T"/>.</exception>
    public T GetOrAdd<T>(object key, Func<T> factory)
        where T : class
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(factory);

        // Lazy with ExecutionAndPublication makes the factory run once even when several callers race to add the key.
        var lazy = _values.GetOrAdd(key, static (_, f) => new Lazy<object>(f, LazyThreadSafetyMode.ExecutionAndPublication), (Func<object>)factory);
        var value = lazy.Value;
        return value as T
            ?? throw new InvalidOperationException($"The value stored for this key is {(value is null ? "null" : "a " + value.GetType().Name)}, not a {typeof(T).Name}.");
    }
}

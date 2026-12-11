// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Azure.Tests;

/// <summary>A clock that says what a test set it to and moves only when the test moves it.</summary>
internal sealed class SettableTimeProvider : TimeProvider
{
    private DateTimeOffset _now;

    public SettableTimeProvider(DateTimeOffset now)
    {
        _now = now;
    }

    /// <summary>Moves the clock forward.</summary>
    /// <param name="by">How far.</param>
    public void Advance(TimeSpan by) => _now += by;

    public override DateTimeOffset GetUtcNow() => _now;
}

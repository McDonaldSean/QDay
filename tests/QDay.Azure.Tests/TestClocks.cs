// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Azure.Tests;

/// <summary>The clocks of the tests.</summary>
internal static class TestClocks
{
    /// <summary>Creates the clock the score tests use: 2027-01-01T00:00:00Z. Every call gives a clock of its own, because a test may move its clock.</summary>
    /// <returns>The clock.</returns>
    public static FakeTimeProvider At2027() => new(new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero));
}

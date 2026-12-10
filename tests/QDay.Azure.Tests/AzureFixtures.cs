// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Azure.Tests;

/// <summary>The recorded, sanitized Azure responses under tests/fixtures/azure, as copied next to the test assembly.</summary>
internal static class AzureFixtures
{
    private static readonly Lazy<(string Name, string Text)[]> Files = new(Load);

    /// <summary>Gets the folder the fixtures are read from.</summary>
    public static string Root { get; } = Path.Combine(AppContext.BaseDirectory, "fixtures", "azure");

    /// <summary>Returns every fixture as its name (the file name without extension) and its text, ordered by name.</summary>
    public static IReadOnlyList<(string Name, string Text)> All() => Files.Value;

    private static (string Name, string Text)[] Load() =>
    [
        .. Directory.EnumerateFiles(Root, "*.json")
            .Order(StringComparer.Ordinal)
            .Select(path => (Path.GetFileNameWithoutExtension(path), File.ReadAllText(path))),
    ];
}

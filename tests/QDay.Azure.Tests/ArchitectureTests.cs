// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Reflection;

namespace QDay.Azure.Tests;

public class ArchitectureTests
{
    private static readonly Assembly Subject = Assembly.Load("QDay.Azure");

    private static string[] ReferencedNames() =>
        [.. Subject.GetReferencedAssemblies().Select(a => a.Name ?? string.Empty)];

    private static bool StartsWithAny(string name, params string[] prefixes) =>
        prefixes.Any(p => name.StartsWith(p, StringComparison.Ordinal));

    [Fact]
    public void Assembly_is_marked_aot_compatible()
    {
        var metadata = Subject.GetCustomAttributes<AssemblyMetadataAttribute>()
            .FirstOrDefault(a => a.Key == "IsAotCompatible");

        Assert.NotNull(metadata);
        Assert.Equal("True", metadata.Value);
    }

    [Fact]
    public void Does_not_reference_reporting_or_aws()
    {
        var offending = ReferencedNames()
            .Where(n => StartsWithAny(n, "QDay.Reporting", "AWSSDK", "Amazon."))
            .ToArray();

        Assert.Empty(offending);
    }
}

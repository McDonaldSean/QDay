// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Reflection;

namespace QDay.Reporting.Tests;

public class ArchitectureTests
{
    private static readonly Assembly Subject = Assembly.Load("QDay.Reporting");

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
    public void Has_no_cloud_sdk_or_other_qday_references()
    {
        var offending = ReferencedNames()
            .Where(n => StartsWithAny(n, "Azure.", "Microsoft.Azure", "AWSSDK", "Amazon.")
                || (n.StartsWith("QDay", StringComparison.Ordinal) && n != "QDay.Core"))
            .ToArray();

        Assert.Empty(offending);
    }
}

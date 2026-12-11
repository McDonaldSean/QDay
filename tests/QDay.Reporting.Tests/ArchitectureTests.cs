// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Reflection;
using System.Text.Json;

namespace QDay.Reporting.Tests;

public class ArchitectureTests
{
    private const string LibraryName = "QDay.Reporting";

    private static readonly Assembly Subject = Assembly.Load(LibraryName);

    // Reads what the build recorded as the library's dependencies. Unlike Assembly.GetReferencedAssemblies(),
    // this also lists a package or project that is declared but never used by the compiled code.
    private static string[] DeclaredDependencies()
    {
        var testAssemblyName = typeof(ArchitectureTests).Assembly.GetName().Name;
        var path = Path.Combine(AppContext.BaseDirectory, testAssemblyName + ".deps.json");
        using var stream = File.OpenRead(path);
        using var document = JsonDocument.Parse(stream);

        foreach (var target in document.RootElement.GetProperty("targets").EnumerateObject())
        {
            foreach (var library in target.Value.EnumerateObject())
            {
                if (library.Name.StartsWith(LibraryName + "/", StringComparison.Ordinal))
                {
                    return library.Value.TryGetProperty("dependencies", out var dependencies)
                        ? [.. dependencies.EnumerateObject().Select(d => d.Name)]
                        : [];
                }
            }
        }

        throw new InvalidOperationException($"{LibraryName} is not listed in {path}.");
    }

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
    public void Depends_on_no_cloud_sdk_and_no_qday_project_except_core()
    {
        var dependencies = DeclaredDependencies();

        // Guards against reading nothing: reporting depends on QDay.Core.
        Assert.Contains("QDay.Core", dependencies);

        var offending = dependencies
            .Where(n => StartsWithAny(n, "Azure.", "Microsoft.Azure", "AWSSDK", "Amazon.")
                || (n.StartsWith("QDay", StringComparison.Ordinal) && n != "QDay.Core"))
            .ToArray();

        Assert.Empty(offending);

        // QDay's libraries write telemetry with System.Diagnostics. The OpenTelemetry link is a project of its own, and a library
        // references neither an OpenTelemetry package nor that project (QDay.OpenTelemetry), which would bring one along.
        Assert.DoesNotContain(dependencies, d => d.Contains("OpenTelemetry", StringComparison.Ordinal));
    }
}

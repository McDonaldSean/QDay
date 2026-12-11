// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Reflection;
using System.Text.Json;

namespace QDay.OpenTelemetry.Tests;

public class ArchitectureTests
{
    private const string LibraryName = "QDay.OpenTelemetry";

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

    [Fact]
    public void Assembly_is_marked_aot_compatible()
    {
        var metadata = Subject.GetCustomAttributes<AssemblyMetadataAttribute>()
            .FirstOrDefault(a => a.Key == "IsAotCompatible");

        Assert.NotNull(metadata);
        Assert.Equal("True", metadata.Value);
    }

    [Fact]
    public void Declares_exactly_qday_core_and_the_opentelemetry_api_as_dependencies()
    {
        var dependencies = DeclaredDependencies();

        Assert.Equal(["OpenTelemetry.Api", "QDay.Core"], dependencies.Order(StringComparer.Ordinal));
    }
}

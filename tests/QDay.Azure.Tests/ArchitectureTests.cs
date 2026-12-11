// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Reflection;
using System.Text.Json;

namespace QDay.Azure.Tests;

public class ArchitectureTests
{
    private const string LibraryName = "QDay.Azure";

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
    public void Reads_keys_with_the_key_vault_keys_package_and_no_other_key_vault_package()
    {
        var dependencies = DeclaredDependencies();

        // The key analyzer uses the Key Vault keys client, next to the certificate client; the package is approved and pinned in Directory.Packages.props.
        Assert.Contains("Azure.Security.KeyVault.Keys", dependencies);
        Assert.Contains("Azure.Security.KeyVault.Certificates", dependencies);
        Assert.Equal(
            ["Azure.Security.KeyVault.Certificates", "Azure.Security.KeyVault.Keys"],
            dependencies.Where(d => d.StartsWith("Azure.Security.KeyVault", StringComparison.Ordinal)).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Does_not_depend_on_reporting_or_aws()
    {
        var dependencies = DeclaredDependencies();

        // Guards against reading nothing: the Azure provider depends on QDay.Core.
        Assert.Contains("QDay.Core", dependencies);

        var offending = dependencies
            .Where(n => StartsWithAny(n, "QDay.Reporting", "AWSSDK", "Amazon."))
            .ToArray();

        Assert.Empty(offending);

        // QDay's libraries write telemetry with System.Diagnostics. The OpenTelemetry link is a project of its own, and a library
        // references neither an OpenTelemetry package nor that project (QDay.OpenTelemetry), which would bring one along.
        Assert.DoesNotContain(dependencies, d => d.Contains("OpenTelemetry", StringComparison.Ordinal));
    }
}

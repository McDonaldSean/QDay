// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Scanning;

namespace QDay.Cli.Tests;

[Collection(ProcessEnvironmentGroup.Name)]
public class PermissionsTests
{
    private static PermissionRequirement Requirement(string provider, string action, PermissionPlane plane, string scope, string? analyzer = null, string? role = null, string? alternative = null) => new()
    {
        ProviderId = provider,
        AnalyzerId = analyzer,
        Action = action,
        Plane = plane,
        Scope = scope,
        SuggestedRole = role,
        Alternative = alternative,
    };

    [Fact]
    public async Task It_prints_every_requirement_of_the_provider_in_the_documented_format_and_exits_with_0()
    {
        var environment = new TestEnvironment();
        environment.Scan.Permissions.AddRange(
        [
            Requirement("fake", "Fake.Service/things/read", PermissionPlane.Management, "everywhere", FakeAnalyzer.AnalyzerId, "Reader", "An access policy"),
            Requirement("fake", "Fake.Service/things/list", PermissionPlane.Data, "each thing"),
            Requirement("other", "Other.Service/items/read", PermissionPlane.Data, "each item", FakeAnalyzer.AnalyzerId, "Item Reader"),
            Requirement("fake", "Fake.Service/things/peek", PermissionPlane.Management, "one thing", null, null, "A special grant"),
        ]);

        var exitCode = await environment.RunAsync("permissions");

        Assert.Equal(0, exitCode);
        Assert.Equal(
            [
                "QDay only reads. A scan needs these permissions:",
                string.Empty,
                "fake",
                "  Fake.Service/things/read",
                "    plane:    Management",
                "    where:    everywhere",
                "    role:     Reader",
                "    or:       An access policy",
                "    used by:  fake.analyzer",
                "  Fake.Service/things/list",
                "    plane:    Data",
                "    where:    each thing",
                "    used by:  the provider itself",
                "  Fake.Service/things/peek",
                "    plane:    Management",
                "    where:    one thing",
                "    or:       A special grant",
                "    used by:  the provider itself",
                string.Empty,
                "other",
                "  Other.Service/items/read",
                "    plane:    Data",
                "    where:    each item",
                "    role:     Item Reader",
                "    used by:  fake.analyzer",
            ],
            environment.OutLines);
        Assert.Empty(environment.ErrorText);
    }

    [Fact]
    public async Task It_creates_the_engine_with_default_options_and_does_not_scan()
    {
        var environment = new TestEnvironment();
        environment.Scan.Permissions.Add(Requirement("fake", "Fake.Service/things/read", PermissionPlane.Management, "everywhere"));
        environment.Scan.Before = _ => throw new InvalidOperationException("The analyzer must not run.");

        var exitCode = await environment.RunAsync("permissions");

        Assert.Equal(0, exitCode);
        Assert.Equal(1, environment.EnginesCreated);
        Assert.NotNull(environment.Options);
        Assert.Empty(environment.Options.Targets);
        Assert.Null(environment.Options.Credential);
        Assert.DoesNotContain("[1/1]", environment.ErrorText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Hostile_values_are_sanitized()
    {
        var environment = new TestEnvironment();
        environment.Scan.Permissions.Add(Requirement("fake", "Fake/\u001b[31mread", PermissionPlane.Management, "where\u202E", null, "role\r\n"));

        await environment.RunAsync("permissions");

        Assert.DoesNotContain('\u001b', environment.OutText);
        Assert.DoesNotContain('\u202E', environment.OutText);
        Assert.DoesNotContain('\r', environment.OutText);
    }

    [Fact]
    public async Task The_real_engine_lists_the_key_vault_certificate_permission()
    {
        var output = new StringWriter { NewLine = "\n" };
        var error = new StringWriter { NewLine = "\n" };
        var real = CliEnvironment.CreateReal() with { Out = output, Error = error };

        // Constructing the provider sends nothing: no sign-in and no request.
        var exitCode = await QDayCommandLine.RunAsync(["permissions"], real, TestContext.Current.CancellationToken);

        Assert.Equal(0, exitCode);
        Assert.Empty(error.ToString());
        var lines = output.ToString().Split('\n');
        Assert.Equal("QDay only reads. A scan needs these permissions:", lines[0]);
        Assert.Contains("azure", lines);
        Assert.Contains("  Microsoft.KeyVault/vaults/certificates/read", lines);
        Assert.Contains("    plane:    Data", lines);
    }


    [Fact]
    public async Task An_argument_exception_from_creating_the_engine_is_printed_without_the_name_of_the_parameter()
    {
        var environment = new TestEnvironment();
        environment.EngineFunctionThrows = new ArgumentException("bad thing", "options");

        var exitCode = await environment.RunAsync("permissions");

        Assert.Equal(ExitCodes.Failed, exitCode);
        Assert.Equal(["bad thing"], environment.ErrorLines);
        Assert.DoesNotContain("Parameter", environment.ErrorText, StringComparison.Ordinal);
        Assert.Empty(environment.OutText);
    }
}

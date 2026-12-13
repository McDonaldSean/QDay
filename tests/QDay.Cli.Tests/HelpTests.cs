// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Reflection;

namespace QDay.Cli.Tests;

public class HelpTests
{
    private static readonly string[] ScanOptions =
    [
        "--subscription", "--management-group", "--vault", "--cloud", "--credential", "--tenant",
        "--probe-tls", "--output", "--out", "--fail-on", "--top", "--quiet", "--verbose", "--help",
    ];

    [Fact]
    public async Task Root_help_exits_with_0_and_names_both_commands_and_the_version_option()
    {
        var environment = new TestEnvironment();

        var exitCode = await environment.RunAsync("--help");

        Assert.Equal(0, exitCode);
        Assert.Contains("Find what breaks on Q-Day.", environment.OutText, StringComparison.Ordinal);
        Assert.Contains("scan", environment.OutText, StringComparison.Ordinal);
        Assert.Contains("permissions", environment.OutText, StringComparison.Ordinal);
        Assert.Contains("--version", environment.OutText, StringComparison.Ordinal);
        Assert.Contains("--help", environment.OutText, StringComparison.Ordinal);
        Assert.Empty(environment.ErrorText);
    }

    [Fact]
    public async Task Scan_help_exits_with_0_and_names_every_option()
    {
        var environment = new TestEnvironment();

        var exitCode = await environment.RunAsync("scan", "--help");

        Assert.Equal(0, exitCode);
        foreach (var option in ScanOptions)
        {
            Assert.Contains(option, environment.OutText, StringComparison.Ordinal);
        }

        Assert.Equal(0, environment.EnginesCreated);
    }

    [Fact]
    public async Task Scan_help_says_plainly_what_the_tls_probe_connects_to_and_sends()
    {
        var environment = new TestEnvironment();

        await environment.RunAsync("scan", "--help");

        var text = string.Join(" ", environment.OutText.Split((char[])['\n', '\r', ' '], StringSplitOptions.RemoveEmptyEntries));
        Assert.Contains("Off by default", text, StringComparison.Ordinal);
        Assert.Contains("port 443", text, StringComparison.Ordinal);
        Assert.Contains("one TLS greeting", text, StringComparison.Ordinal);
        Assert.Contains("never completes a handshake", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Permissions_help_exits_with_0_and_says_what_the_command_does()
    {
        var environment = new TestEnvironment();

        var exitCode = await environment.RunAsync("permissions", "--help");

        Assert.Equal(0, exitCode);
        Assert.Contains("permissions", environment.OutText, StringComparison.Ordinal);
        Assert.Contains("--help", environment.OutText, StringComparison.Ordinal);
        Assert.Equal(0, environment.EnginesCreated);
    }

    [Fact]
    public async Task Version_prints_the_version_of_the_environment_and_nothing_else()
    {
        var environment = new TestEnvironment();

        var exitCode = await environment.RunAsync("--version");

        Assert.Equal(0, exitCode);
        Assert.Equal([TestEnvironment.Version], environment.OutLines);
        Assert.Empty(environment.ErrorText);
    }

    [Fact]
    public void Every_command_and_option_has_a_description_and_none_claims_an_affiliation()
    {
        var root = QDayCommandLine.Create(new TestEnvironment().Environment);

        var symbols = new List<System.CommandLine.Symbol> { root };
        foreach (var command in root.Subcommands)
        {
            symbols.Add(command);
            symbols.AddRange(command.Options);
        }

        symbols.AddRange(root.Options);
        Assert.All(symbols, symbol => Assert.False(string.IsNullOrWhiteSpace(symbol.Description), symbol.Name));
        Assert.All(symbols, symbol => Assert.DoesNotContain("Microsoft", symbol.Description, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void The_real_environment_reports_the_version_of_the_tool_assembly()
    {
        var expected = typeof(CliEnvironment).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;

        Assert.False(string.IsNullOrEmpty(expected));
        Assert.Equal(expected, CliEnvironment.CreateReal().Version);
    }

    private static string DescriptionOf(string option)
    {
        var scan = Assert.Single(QDayCommandLine.Create(new TestEnvironment().Environment).Subcommands, command => command.Name == "scan");
        return Assert.Single(scan.Options, candidate => candidate.Name == option).Description!;
    }

    [Fact]
    public void The_help_of_top_says_that_it_also_limits_the_resource_lines_of_the_not_read_block()
    {
        var description = DescriptionOf("--top");

        Assert.Contains("Not read", description, StringComparison.Ordinal);
        Assert.Contains("resource lines", description, StringComparison.Ordinal);
        Assert.Contains("Report files always hold every finding", description, StringComparison.Ordinal);
    }

    [Fact]
    public void The_help_of_tenant_names_the_credentials_that_use_it_and_those_that_do_not()
    {
        var description = DescriptionOf("--tenant");

        Assert.Contains("Used by azure-cli, workload-identity and default", description, StringComparison.Ordinal);
        Assert.Contains("environment and managed-identity do not use it", description, StringComparison.Ordinal);
        Assert.Contains("GUID", description, StringComparison.Ordinal);
    }

    [Fact]
    public void The_help_of_vault_says_that_the_vault_must_belong_to_the_cloud()
    {
        Assert.Contains("The vault must belong to the cloud of --cloud.", DescriptionOf("--vault"), StringComparison.Ordinal);
    }

    [Fact]
    public void The_help_of_cloud_says_that_azure_cli_uses_the_cloud_the_azure_cli_is_set_to()
    {
        Assert.Contains("With azure-cli the sign-in uses the cloud the Azure CLI is set to.", DescriptionOf("--cloud"), StringComparison.Ordinal);
    }

    [Fact]
    public void The_description_of_scan_says_what_is_scanned_and_names_the_exit_codes_in_one_line()
    {
        var scan = Assert.Single(QDayCommandLine.Create(new TestEnvironment().Environment).Subcommands, command => command.Name == "scan");

        Assert.Contains("certificates and keys in Key Vaults", scan.Description, StringComparison.Ordinal);
        Assert.Contains("Exit codes: 0 complete, 1 a finding reached --fail-on, 2 incomplete, 3 could not run, 130 cancelled.", scan.Description, StringComparison.Ordinal);
        Assert.DoesNotContain('\n', scan.Description!);
    }

    [Fact]
    public async Task The_scan_help_shows_the_new_texts()
    {
        var environment = new TestEnvironment();

        await environment.RunAsync("scan", "--help");

        var text = string.Join(' ', environment.OutText.Split([' ', '\n', '\r'], StringSplitOptions.RemoveEmptyEntries));
        Assert.Contains("Exit codes: 0 complete, 1 a finding reached --fail-on, 2 incomplete, 3 could not run, 130 cancelled.", text, StringComparison.Ordinal);
        Assert.Contains("environment and managed-identity do not use it", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task No_help_text_mentions_a_response_file_or_a_directive()
    {
        var environment = new TestEnvironment();

        await environment.RunAsync("--help");
        await environment.RunAsync("scan", "--help");

        Assert.DoesNotContain("@", environment.OutText, StringComparison.Ordinal);
        Assert.DoesNotContain("[suggest]", environment.OutText, StringComparison.Ordinal);
    }
}

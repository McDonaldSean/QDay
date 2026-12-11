// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.CommandLine;

using Microsoft.Extensions.Logging.Abstractions;

using QDay.Azure;
using QDay.Core.Scanning;

namespace QDay.Cli;

/// <summary>The <c>permissions</c> command: lists what a scan needs. It sends nothing.</summary>
internal static class PermissionsCommand
{
    /// <summary>Creates the <c>permissions</c> command.</summary>
    /// <param name="environment">What the command takes from outside.</param>
    /// <param name="error">The writer for standard error.</param>
    /// <returns>The command.</returns>
    public static Command Create(CliEnvironment environment, LineWriter error)
    {
        var command = new Command("permissions", "List the permissions a scan needs. It sends nothing.");
        command.SetAction(_ => Run(environment, error));
        return command;
    }

    /// <summary>Prints the permissions.</summary>
    /// <param name="environment">What the command takes from outside.</param>
    /// <param name="error">The writer for standard error.</param>
    /// <returns>The exit code.</returns>
    public static int Run(CliEnvironment environment, LineWriter error)
    {
        try
        {
            var engine = environment.CreateEngine(new AzureScanOptions(), NullLoggerFactory.Instance);
            foreach (var line in Format(engine.DescribePermissions()))
            {
                environment.Out.WriteLine(line);
            }

            return ExitCodes.Success;
        }
        catch (ArgumentException ex)
        {
            error.WriteLine(ConsoleText.ArgumentMessage(ex));
            return ExitCodes.Failed;
        }
        catch (Exception ex)
        {
            error.WriteLine("Unexpected error: " + ConsoleText.SanitizeMessage(ex.GetType().Name));
            return ExitCodes.Failed;
        }
    }

    private static List<string> Format(IReadOnlyList<PermissionRequirement> requirements)
    {
        var lines = new List<string> { "QDay only reads. A scan needs these permissions:" };

        // Grouped by provider, in the order the providers first appear.
        var providers = new List<string>();
        foreach (var requirement in requirements)
        {
            if (!providers.Contains(requirement.ProviderId, StringComparer.Ordinal))
            {
                providers.Add(requirement.ProviderId);
            }
        }

        foreach (var provider in providers)
        {
            lines.Add(string.Empty);
            lines.Add(ConsoleText.Field(provider));
            foreach (var requirement in requirements)
            {
                if (!string.Equals(requirement.ProviderId, provider, StringComparison.Ordinal))
                {
                    continue;
                }

                lines.Add("  " + ConsoleText.Field(requirement.Action));
                lines.Add("    plane:    " + PlaneText(requirement.Plane));
                lines.Add("    where:    " + ConsoleText.Field(requirement.Scope));
                if (!string.IsNullOrEmpty(requirement.SuggestedRole))
                {
                    lines.Add("    role:     " + ConsoleText.Field(requirement.SuggestedRole));
                }

                if (!string.IsNullOrEmpty(requirement.Alternative))
                {
                    lines.Add("    or:       " + ConsoleText.Field(requirement.Alternative));
                }

                var usedBy = string.IsNullOrEmpty(requirement.AnalyzerId) ? "the provider itself" : ConsoleText.Field(requirement.AnalyzerId);
                lines.Add("    used by:  " + usedBy);
            }
        }

        return lines;
    }

    private static string PlaneText(PermissionPlane plane) => plane switch
    {
        PermissionPlane.Management => "Management",
        PermissionPlane.Data => "Data",
        _ => "Unknown",
    };
}

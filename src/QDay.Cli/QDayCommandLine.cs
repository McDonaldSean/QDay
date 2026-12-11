// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.CommandLine;
using System.CommandLine.Invocation;
using System.CommandLine.Parsing;

namespace QDay.Cli;

/// <summary>The command line of the tool: the root command with <c>scan</c> and <c>permissions</c>, and how it is run.</summary>
internal static class QDayCommandLine
{
    /// <summary>Creates the root command, with a writer of its own for standard error.</summary>
    /// <param name="environment">What the commands take from outside.</param>
    /// <returns>The root command.</returns>
    public static RootCommand Create(CliEnvironment environment)
    {
        ArgumentNullException.ThrowIfNull(environment);

        return Create(environment, new LineWriter(environment.Error));
    }

    /// <summary>Creates the root command.</summary>
    /// <param name="environment">What the commands take from outside.</param>
    /// <param name="error">The one writer for standard error of this invocation: progress lines, log lines and error lines all go through it, so that they cannot be mixed.</param>
    /// <returns>The root command.</returns>
    public static RootCommand Create(CliEnvironment environment, LineWriter error)
    {
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentNullException.ThrowIfNull(error);

        var root = new RootCommand("Find what breaks on Q-Day.");

        // The tool documents no directive, and a directive such as [suggest] or [env:NAME=value] changes what a command line does.
        root.Directives.Clear();

        // The library's version option reports the version of the entry assembly; the tool reports the version of its environment.
        foreach (var option in root.Options.OfType<VersionOption>().ToArray())
        {
            root.Options.Remove(option);
        }

        var version = new Option<bool>("--version") { Description = "Show the version of the tool." };
        version.Action = new VersionAction(environment.Version);
        root.Options.Add(version);

        root.Subcommands.Add(ScanCommand.Create(environment, error));
        root.Subcommands.Add(PermissionsCommand.Create(environment, error));
        return root;
    }

    /// <summary>Parses the arguments and runs the command.</summary>
    /// <param name="args">The command line arguments.</param>
    /// <param name="environment">What the commands take from outside.</param>
    /// <param name="cancellationToken">Cancels the command. The library also cancels the token it gives the command when the process is asked to stop, for example with Ctrl+C.</param>
    /// <returns>The exit code, see <see cref="ExitCodes"/>.</returns>
    public static async Task<int> RunAsync(string[] args, CliEnvironment environment, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(environment);

        var error = new LineWriter(environment.Error);
        try
        {
            // A token that starts with @ is an ordinary argument: the tool does not read arguments from a file, and a command line built from outside input could name any file.
            var parserConfiguration = new ParserConfiguration { ResponseFileTokenReplacer = null };
            var parseResult = Create(environment, error).Parse(args, parserConfiguration);
            // The tool documents no directive; the library still recognises a token in square brackets in front of a command, so it is refused here instead of being ignored.
            if (parseResult.Tokens.FirstOrDefault(token => token.Type == TokenType.Directive) is { } directive)
            {
                error.WriteLine(ConsoleText.SanitizeMessage($"Unrecognized command or argument '{directive.Value}'."));
                return ExitCodes.Failed;
            }

            if (parseResult.Action is ParseErrorAction)
            {
                foreach (var parseError in parseResult.Errors)
                {
                    error.WriteLine(ConsoleText.SanitizeMessage(parseError.Message));
                }

                return ExitCodes.Failed;
            }

            var configuration = new InvocationConfiguration
            {
                Output = environment.Out,
                Error = environment.Error,
                EnableDefaultExceptionHandler = false,
            };

            return await parseResult.InvokeAsync(configuration, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            error.WriteLine("Cancelled.");
            return ExitCodes.Cancelled;
        }
        catch (Exception ex)
        {
            error.WriteLine("Unexpected error: " + ConsoleText.SanitizeMessage(ex.GetType().Name));
            return ExitCodes.Failed;
        }
    }

    private sealed class VersionAction(string version) : SynchronousCommandLineAction
    {
        public override int Invoke(ParseResult parseResult)
        {
            parseResult.InvocationConfiguration.Output.WriteLine(ConsoleText.Sanitize(version));
            return ExitCodes.Success;
        }
    }
}

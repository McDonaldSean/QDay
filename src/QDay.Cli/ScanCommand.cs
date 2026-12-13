// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.CommandLine;
using System.CommandLine.Parsing;
using System.Globalization;

using QDay.Azure;
using QDay.Core.Model;
using QDay.Core.Scanning;
using QDay.Reporting;

namespace QDay.Cli;

/// <summary>The <c>scan</c> command: describes its options, reads them and runs the scan.</summary>
internal sealed class ScanCommand
{
    private static readonly string[] CloudWords = ["public", "usgov", "china"];
    private static readonly string[] CredentialWords = ["azure-cli", "environment", "workload-identity", "managed-identity", "default"];
    private static readonly string[] PriorityWords = ["info", "low", "medium", "high", "critical"];

    private readonly CliEnvironment _environment;
    private readonly Option<string[]> _subscription;
    private readonly Option<string[]> _managementGroup;
    private readonly Option<string[]> _vault;
    private readonly Option<string> _cloud;
    private readonly Option<string> _credential;
    private readonly Option<string> _tenant;
    private readonly Option<bool> _probeTls;
    private readonly Option<string[]> _output;
    private readonly Option<string> _out;
    private readonly Option<string> _failOn;
    private readonly Option<int> _top;
    private readonly Option<bool> _quiet;
    private readonly Option<bool> _verbose;

    private ScanCommand(CliEnvironment environment)
    {
        _environment = environment;

        _subscription = new Option<string[]>("--subscription")
        {
            Description = "A subscription to scan, as a GUID. Can be given more than once.",
            HelpName = "id",
            Arity = ArgumentArity.OneOrMore,
        };
        _subscription.Validators.Add(result => ValidateEach(result, "--subscription", AzureOptionsFactory.CheckSubscription));

        _managementGroup = new Option<string[]>("--management-group")
        {
            Description = "A management group whose subscriptions are scanned. Can be given more than once.",
            HelpName = "id",
            Arity = ArgumentArity.OneOrMore,
        };
        _managementGroup.Validators.Add(result => ValidateEach(result, "--management-group", AzureOptionsFactory.CheckManagementGroup));

        _vault = new Option<string[]>("--vault")
        {
            Description = "The URI of one Key Vault to scan, for example https://name.vault.azure.net. The vault must belong to the cloud of --cloud. Can be given more than once.",
            HelpName = "uri",
            Arity = ArgumentArity.OneOrMore,
        };
        _vault.Validators.Add(result => ValidateEach(result, "--vault", AzureOptionsFactory.CheckVault));

        _cloud = new Option<string>("--cloud")
        {
            Description = "The cloud to scan: public, usgov or china. With azure-cli the sign-in uses the cloud the Azure CLI is set to.",
            HelpName = "cloud",
            DefaultValueFactory = _ => CloudWords[0],
        };
        AcceptOnly(_cloud, "--cloud", CloudWords);

        _credential = new Option<string>("--credential")
        {
            Description = "How to sign in: azure-cli (the account of \"az login\"), environment, workload-identity, managed-identity or default (the full default chain). The default is azure-cli, because the full chain tries other sources first and a scan could run as an identity nobody chose.",
            HelpName = "credential",
            DefaultValueFactory = _ => CredentialWords[0],
        };
        AcceptOnly(_credential, "--credential", CredentialWords);

        _tenant = new Option<string>("--tenant")
        {
            Description = "The tenant to sign in to, as a tenant ID (a GUID) or a domain name, when the account has more than one. Used by azure-cli, workload-identity and default; environment and managed-identity do not use it.",
            HelpName = "tenant",
        };
        _tenant.Validators.Add(result =>
        {
            var value = result.GetValueOrDefault<string>();
            if (value is not null && !AzureOptionsFactory.IsTenant(value))
            {
                result.AddError("--tenant must be a tenant ID (a GUID) or a domain name.");
            }
        });

        _probeTls = new Option<bool>("--probe-tls")
        {
            Description = "Also measure which key exchange the TLS endpoints negotiate. Off by default. QDay then connects, from this machine, to the host names of the App Service and Functions sites and the Azure Front Door endpoints that the scan found, on port 443 and no other port, and sends one TLS greeting (a ClientHello that holds no key) on each of two connections per host. It reads the first reply, an alert or a hello, and closes: it never completes a handshake, sends application data or follows a redirect, and it does not retry. At most 4 hosts per scope at a time, 5 seconds per connection attempt and 10 seconds per probe. A custom domain can resolve to infrastructure of someone else (a CDN or a firewall), and a TLS-inspecting proxy between this machine and the host would answer instead of the server: the probe measures whatever answers on that name. A host that cannot be measured is listed as not read and makes the scan incomplete. Needs the Reader role on the subscriptions, to list the sites and Front Door endpoints.",
        };

        var formats = string.Join(", ", environment.ReportWriters.Select(writer => writer.Format));
        _output = new Option<string[]>("--output")
        {
            Description = $"The report files to write, as formats separated by commas: {formats}. Can be given more than once. Without this option no file is written.",
            HelpName = "formats",
            Arity = ArgumentArity.OneOrMore,
        };
        _output.Validators.Add(result => ValidateFormats(result, environment.ReportWriters));

        _out = new Option<string>("--out")
        {
            Description = "The directory for the report files; it is created when it does not exist. The default is the current directory. Needs --output.",
            HelpName = "directory",
        };
        _out.Validators.Add(result =>
        {
            var value = result.GetValueOrDefault<string>();
            if (value is not null && ReportFiles.CheckDirectory(value, environment.CurrentDirectory) is { } message)
            {
                result.AddError($"Invalid value '{value}' for option '--out': {message}");
            }
        });

        _failOn = new Option<string>("--fail-on")
        {
            Description = "Exit with code 1 when a finding has this priority or a higher one: info, low, medium, high or critical.",
            HelpName = "priority",
        };
        AcceptOnly(_failOn, "--fail-on", PriorityWords);

        _top = new Option<int>("--top")
        {
            Description = "How many findings the console lists. It also limits the resource lines of the Not read block. Report files always hold every finding.",
            HelpName = "n",
            DefaultValueFactory = _ => 20,
            CustomParser = ParseTop,
        };

        _quiet = new Option<bool>("--quiet")
        {
            Description = "Write no progress lines and no log lines on standard error. Not together with --verbose.",
        };

        _verbose = new Option<bool>("--verbose")
        {
            Description = "Also write log lines of level Information on standard error. Not together with --quiet.",
        };
    }

    /// <summary>Creates the <c>scan</c> command.</summary>
    /// <param name="environment">What the command takes from outside.</param>
    /// <param name="error">The one writer for standard error of this invocation.</param>
    /// <returns>The command.</returns>
    public static Command Create(CliEnvironment environment, LineWriter error)
    {
        var scan = new ScanCommand(environment);
        var command = new Command("scan", "Scan the certificates and keys in Key Vaults, and the TLS listener certificates and the key exchange of the HTTPS listeners of Application Gateways in the scanned subscriptions, for cryptography that a quantum computer will break, and rank what to migrate first, with the dated milestones that apply to what it found. It never changes anything and only reads from Azure; with --probe-tls it also sends TLS greetings to the host names it found, on port 443 (see that option). Exit codes: 0 complete, 1 a finding reached --fail-on, 2 incomplete, 3 could not run, 130 cancelled.")
        {
            scan._subscription,
            scan._managementGroup,
            scan._vault,
            scan._cloud,
            scan._credential,
            scan._tenant,
            scan._probeTls,
            scan._output,
            scan._out,
            scan._failOn,
            scan._top,
            scan._quiet,
            scan._verbose,
        };

        command.Validators.Add(result =>
        {
            if (result.GetResult(scan._out) is not null && result.GetResult(scan._output) is null)
            {
                result.AddError("Option '--out' needs option '--output': it says where the report files go, not which ones to write.");
            }

            if (result.GetValue(scan._quiet) && result.GetValue(scan._verbose))
            {
                result.AddError("Options '--quiet' and '--verbose' cannot be used together.");
            }
        });

        command.SetAction((parseResult, cancellationToken) => RunAsync(scan.Read(parseResult), environment, error, cancellationToken));
        return command;
    }

    /// <summary>Runs a scan and prints its result.</summary>
    /// <param name="settings">The settings.</param>
    /// <param name="environment">What the command takes from outside.</param>
    /// <param name="error">The one writer for standard error of this invocation: the log lines, the progress lines and the error lines go through it.</param>
    /// <param name="cancellationToken">Cancels the scan.</param>
    /// <returns>The exit code.</returns>
    public static async Task<int> RunAsync(ScanSettings settings, CliEnvironment environment, LineWriter error, CancellationToken cancellationToken)
    {
        try
        {
            AzureScanOptions options;
            ScanEngine engine;
            var loggerFactory = CliLoggerFactory.Create(error, settings.Quiet, settings.Verbose);
            try
            {
                options = AzureOptionsFactory.Create(settings, environment.GetEnvironmentVariable);
                engine = environment.CreateEngine(options, loggerFactory);
            }
            catch (ArgumentException ex)
            {
                error.WriteLine(ConsoleText.ArgumentMessage(ex));
                return ExitCodes.Failed;
            }

            IProgress<ScanProgress>? progress = settings.Quiet ? null : new ProgressLines(error);
            // A cancellation that the engine notices, or that a report writer notices while it writes, ends the command with exit code 130 and prints no result.
            var result = await engine.RunAsync(progress, cancellationToken).ConfigureAwait(false);

            var outcome = new ReportFiles.Outcome([], null, null);
            if (settings.Reports.Count > 0)
            {
                var directory = settings.OutDirectory ?? environment.CurrentDirectory;

                // A relative directory is relative to the current directory of the environment, not to the one of the process.
                if (directory.Length > 0 && !Path.IsPathRooted(directory))
                {
                    directory = Path.Combine(environment.CurrentDirectory, directory);
                }
                outcome = await ReportFiles.WriteAsync(settings.Reports, new ScanReport(result, environment.Version), directory, cancellationToken).ConfigureAwait(false);
            }

            // From here on the scan is over: the engine has returned and every report file is in place (or the failure to write one is known). The result of a scan that ran is
            // always printed, and the exit code is the normal one, also when a cancellation arrives while the result is printed and also when a writer finished although the
            // token was cancelled. Only a cancellation noticed before this point gives 130; nothing below looks at the token.
            foreach (var line in ScanSummary.Format(result, environment.Version, settings.Top, outcome.Paths))
            {
                environment.Out.WriteLine(line);
            }

            if (outcome.FailedPath is not null)
            {
                error.WriteLine(ConsoleText.SanitizeMessage($"Could not write {outcome.FailedPath}: {outcome.FailureMessage}"));
                return ExitCodes.Failed;
            }

            return ExitCodeOf(result, settings.FailOn);
        }
        catch (ScanIntegrityException ex)
        {
            error.WriteLine("The scan was stopped: " + ConsoleText.SanitizeMessage(ex.Message));
            error.WriteLine("Nothing was changed.");
            return ExitCodes.Failed;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            error.WriteLine("Cancelled.");
            return ExitCodes.Cancelled;
        }
        catch (Exception ex)
        {
            error.WriteLine("Unexpected error: " + ConsoleText.SanitizeMessage(ex.GetType().Name));
            if (settings.Verbose)
            {
                error.WriteLine(ConsoleText.SanitizeMessage(ex.Message));
            }

            return ExitCodes.Failed;
        }
    }

    private static int ExitCodeOf(ScanResult result, FindingPriority? failOn)
    {
        if (failOn is { } threshold && result.HasFindingsAtOrAbove(threshold))
        {
            return ExitCodes.FindingsAtThreshold;
        }

        return result.Status == ScanStatus.Complete ? ExitCodes.Success : ExitCodes.IncompleteScan;
    }

    // The library's own check for a list of words writes a message over several lines, which the sanitizing of error lines would turn into question marks.
    private static void AcceptOnly(Option<string> option, string name, string[] words) =>
        option.Validators.Add(result =>
        {
            var value = result.GetValueOrDefault<string>();
            if (value is not null && !words.Contains(value, StringComparer.OrdinalIgnoreCase))
            {
                result.AddError($"Invalid value '{value}' for option '{name}'. The values are: {string.Join(", ", words)}.");
            }
        });

    private static int ParseTop(ArgumentResult result)
    {
        var text = result.Tokens.Count == 1 ? result.Tokens[0].Value : string.Empty;
        if (!int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var value) || value < 0)
        {
            result.AddError($"Invalid value '{text}' for option '--top': it must be a whole number of 0 or more.");
            return 0;
        }

        return value;
    }

    private static void ValidateEach(OptionResult result, string name, Func<string, string?> check)
    {
        foreach (var value in result.GetValueOrDefault<string[]>() ?? [])
        {
            if (check(value) is { } message)
            {
                result.AddError($"Invalid value '{value}' for option '{name}': {message}");
            }
        }
    }

    private static void ValidateFormats(OptionResult result, IReadOnlyList<ReportWriter> writers)
    {
        foreach (var value in result.GetValueOrDefault<string[]>() ?? [])
        {
            foreach (var format in value.Split(','))
            {
                if (FindWriter(writers, format.Trim()) is null)
                {
                    var known = string.Join(", ", writers.Select(writer => writer.Format));
                    result.AddError($"Unknown report format '{format.Trim()}' for option '--output'. The known formats are: {known}.");
                }
            }
        }
    }

    private static ReportWriter? FindWriter(IReadOnlyList<ReportWriter> writers, string format)
    {
        foreach (var writer in writers)
        {
            if (string.Equals(writer.Format, format, StringComparison.OrdinalIgnoreCase))
            {
                return writer;
            }
        }

        return null;
    }

    private static CloudChoice ReadCloud(string word) => Is(word, "usgov") ? CloudChoice.UsGovernment : Is(word, "china") ? CloudChoice.China : CloudChoice.Public;

    private static CredentialChoice ReadCredential(string word) =>
        Is(word, "environment") ? CredentialChoice.Environment
        : Is(word, "workload-identity") ? CredentialChoice.WorkloadIdentity
        : Is(word, "managed-identity") ? CredentialChoice.ManagedIdentity
        : Is(word, "default") ? CredentialChoice.Default
        : CredentialChoice.AzureCli;

    private static FindingPriority? ReadPriority(string? word) =>
        word is null ? null
        : Is(word, "critical") ? FindingPriority.Critical
        : Is(word, "high") ? FindingPriority.High
        : Is(word, "medium") ? FindingPriority.Medium
        : Is(word, "low") ? FindingPriority.Low
        : FindingPriority.Info;

    private static bool Is(string word, string expected) => string.Equals(word, expected, StringComparison.OrdinalIgnoreCase);

    private ScanSettings Read(ParseResult parseResult)
    {
        var requested = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var value in parseResult.GetValue(_output) ?? [])
        {
            foreach (var format in value.Split(','))
            {
                requested.Add(format.Trim());
            }
        }

        // The files are written in the order of the writers, whatever the order of the option.
        var reports = _environment.ReportWriters.Where(writer => requested.Contains(writer.Format)).ToArray();

        return new ScanSettings
        {
            Subscriptions = parseResult.GetValue(_subscription) ?? [],
            ManagementGroups = parseResult.GetValue(_managementGroup) ?? [],
            Vaults = parseResult.GetValue(_vault) ?? [],
            Cloud = ReadCloud(parseResult.GetValue(_cloud) ?? CloudWords[0]),
            Credential = ReadCredential(parseResult.GetValue(_credential) ?? CredentialWords[0]),
            Tenant = parseResult.GetValue(_tenant),
            ProbeTls = parseResult.GetValue(_probeTls),
            Reports = reports,
            OutDirectory = parseResult.GetValue(_out),
            FailOn = ReadPriority(parseResult.GetValue(_failOn)),
            Top = parseResult.GetValue(_top),
            Quiet = parseResult.GetValue(_quiet),
            Verbose = parseResult.GetValue(_verbose),
        };
    }
}

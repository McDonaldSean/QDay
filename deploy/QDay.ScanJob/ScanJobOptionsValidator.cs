// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using Microsoft.Extensions.Options;

namespace QDay.ScanJob;

/// <summary>Checks every setting of the job and reports every problem at once. A message says which setting is wrong and never repeats its value.</summary>
internal sealed class ScanJobOptionsValidator : IValidateOptions<ScanJobOptions>
{
    /// <inheritdoc/>
    public ValidateOptionsResult Validate(string? name, ScanJobOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        var failures = new List<string>();
        if (string.IsNullOrWhiteSpace(options.Storage))
        {
            failures.Add("The storage is not set. Set ConnectionStrings__blobs to a blob service URI or a connection string.");
        }

        Check(failures, () => ScanJobSettings.ReadTargets(options.Subscriptions, options.ManagementGroups));
        Check(failures, () => ScanJobSettings.ReadIdentity(options.ManagedIdentityClientId, options.ManagedIdentityResourceId));
        Check(failures, () => ScanJobSettings.ReadReports(options.Reports));
        Check(failures, () => ScanJobSettings.ReadContainerName(options.ContainerName));
        Check(failures, () => ScanJobSettings.ReadCloud(options.Cloud));

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }

    // The rules live in ScanJobSettings, which parses the values: a rule that is broken throws, and the message is the failure.
    private static void Check(List<string> failures, Action parse)
    {
        try
        {
            parse();
        }
        catch (InvalidOperationException ex)
        {
            failures.Add(ex.Message);
        }
    }
}

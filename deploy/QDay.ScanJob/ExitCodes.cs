// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using QDay.Core.Model;

namespace QDay.ScanJob;

/// <summary>The exit codes of the job. They are the ones of <c>qday scan</c>, without <c>1</c>, which belongs to <c>--fail-on</c>.</summary>
internal static class ExitCodes
{
    /// <summary>The scan is complete and the reports are written.</summary>
    public const int Success = 0;

    /// <summary>The scan is incomplete: something could not be read. The reports are written and say what.</summary>
    public const int Incomplete = 2;

    /// <summary>The job could not run: invalid settings, a failed sign-in or a storage that could not be written.</summary>
    public const int Failed = 3;

    /// <summary>The job was cancelled.</summary>
    public const int Cancelled = 130;

    /// <summary>Maps the result of a scan to an exit code.</summary>
    /// <param name="result">The result.</param>
    /// <returns>The exit code.</returns>
    public static int For(ScanResult result)
    {
        ArgumentNullException.ThrowIfNull(result);

        if (result.Status == ScanStatus.Complete)
        {
            return Success;
        }

        // A scan that read nothing because the sign-in failed did not run, whatever the engine calls it.
        var signInFailed = result.Skipped.Any(skipped => skipped.Reason == SkipReason.AuthenticationFailed)
            || result.UnresolvedTargets.Any(target => target.Reason == SkipReason.AuthenticationFailed);
        return result.Status == ScanStatus.NothingScanned && signInFailed ? Failed : Incomplete;
    }
}

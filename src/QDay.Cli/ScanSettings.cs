// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using QDay.Core.Model;
using QDay.Reporting;

namespace QDay.Cli;

/// <summary>The cloud a scan talks to, as chosen with <c>--cloud</c>.</summary>
internal enum CloudChoice
{
    /// <summary><c>public</c>.</summary>
    Public = 0,

    /// <summary><c>usgov</c>.</summary>
    UsGovernment = 1,

    /// <summary><c>china</c>.</summary>
    China = 2,
}

/// <summary>How to sign in, as chosen with <c>--credential</c>.</summary>
internal enum CredentialChoice
{
    /// <summary><c>azure-cli</c>: the account of <c>az login</c>.</summary>
    AzureCli = 0,

    /// <summary><c>environment</c>.</summary>
    Environment = 1,

    /// <summary><c>workload-identity</c>.</summary>
    WorkloadIdentity = 2,

    /// <summary><c>managed-identity</c>.</summary>
    ManagedIdentity = 3,

    /// <summary><c>default</c>: QDay.Azure creates its default credential.</summary>
    Default = 4,
}

/// <summary>The values of the <c>scan</c> command line after parsing, before anything is created from them.</summary>
internal sealed record ScanSettings
{
    /// <summary>Gets the subscription IDs, in the order given.</summary>
    public IReadOnlyList<string> Subscriptions { get; init; } = [];

    /// <summary>Gets the management group IDs, in the order given.</summary>
    public IReadOnlyList<string> ManagementGroups { get; init; } = [];

    /// <summary>Gets the Key Vault URIs, in the order given.</summary>
    public IReadOnlyList<string> Vaults { get; init; } = [];

    /// <summary>Gets the cloud.</summary>
    public CloudChoice Cloud { get; init; } = CloudChoice.Public;

    /// <summary>Gets how to sign in.</summary>
    public CredentialChoice Credential { get; init; } = CredentialChoice.AzureCli;

    /// <summary>Gets the tenant to sign in to, or <see langword="null"/>.</summary>
    public string? Tenant { get; init; }

    /// <summary>Gets a value indicating whether <c>--probe-tls</c> was given.</summary>
    public bool ProbeTls { get; init; }

    /// <summary>Gets the writers of the report files to write, each once, in the order of the environment's list of writers.</summary>
    public IReadOnlyList<ReportWriter> Reports { get; init; } = [];

    /// <summary>Gets the directory for the report files, or <see langword="null"/> for the current directory.</summary>
    public string? OutDirectory { get; init; }

    /// <summary>Gets the lowest priority that makes the command exit with code 1, or <see langword="null"/>.</summary>
    public FindingPriority? FailOn { get; init; }

    /// <summary>Gets how many findings and skipped resources the console lists.</summary>
    public int Top { get; init; } = 20;

    /// <summary>Gets a value indicating whether <c>--quiet</c> was given.</summary>
    public bool Quiet { get; init; }

    /// <summary>Gets a value indicating whether <c>--verbose</c> was given.</summary>
    public bool Verbose { get; init; }
}

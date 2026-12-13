// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

namespace QDay.ScanJob;

/// <summary>How the job signs in to Azure. The environment decides; there is no setting for it.</summary>
internal enum CredentialKind
{
    /// <summary><c>DefaultAzureCredential</c>: the whole chain, for a developer machine only.</summary>
    Default,

    /// <summary>Workload identity, from the variables that the platform sets for it.</summary>
    WorkloadIdentity,

    /// <summary>The managed identity of the Azure resource the job runs in.</summary>
    ManagedIdentity,
}

/// <summary>Chooses the credential from the name of the host environment and the environment variables. It creates nothing and asks for no token.</summary>
internal static class CredentialSelection
{
    /// <summary>The variables that <c>WorkloadIdentityCredential</c> reads when it is created without options. Platforms that support workload identity set all three.</summary>
    private static readonly string[] WorkloadVariables = ["AZURE_FEDERATED_TOKEN_FILE", "AZURE_CLIENT_ID", "AZURE_TENANT_ID"];

    /// <summary>The rule: in Development the default chain, which finds the login of the developer; anywhere else workload identity when its variables are set, otherwise a managed identity. Never the chain outside Development.</summary>
    /// <param name="environmentName">The name of the host environment.</param>
    /// <param name="getVariable">Reads an environment variable; it returns <see langword="null"/> for one that is not set.</param>
    /// <returns>The kind of credential.</returns>
    public static CredentialKind Choose(string? environmentName, Func<string, string?> getVariable)
    {
        ArgumentNullException.ThrowIfNull(getVariable);

        if (string.Equals(environmentName, "Development", StringComparison.OrdinalIgnoreCase))
        {
            return CredentialKind.Default;
        }

        return WorkloadVariables.All(name => !string.IsNullOrWhiteSpace(getVariable(name))) ? CredentialKind.WorkloadIdentity : CredentialKind.ManagedIdentity;
    }
}

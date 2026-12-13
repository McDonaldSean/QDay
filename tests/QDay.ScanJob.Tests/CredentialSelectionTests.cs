// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

namespace QDay.ScanJob.Tests;

public class CredentialSelectionTests
{
    private static readonly Dictionary<string, string?> WorkloadVariables = new()
    {
        ["AZURE_FEDERATED_TOKEN_FILE"] = "/var/run/token",
        ["AZURE_CLIENT_ID"] = "client",
        ["AZURE_TENANT_ID"] = "tenant",
    };

    private static CredentialKind Choose(string? environmentName, Dictionary<string, string?>? variables = null) =>
        CredentialSelection.Choose(environmentName, name => variables is not null && variables.TryGetValue(name, out var value) ? value : null);

    [Theory]
    [InlineData("Development")]
    [InlineData("development")]
    public void Development_uses_the_default_chain_whatever_the_variables_are(string environment)
    {
        Assert.Equal(CredentialKind.Default, Choose(environment));
        Assert.Equal(CredentialKind.Default, Choose(environment, WorkloadVariables));
    }

    [Theory]
    [InlineData("Production")]
    [InlineData("Staging")]
    [InlineData("")]
    [InlineData(null)]
    public void Outside_development_workload_identity_is_used_when_its_variables_are_set(string? environment)
    {
        Assert.Equal(CredentialKind.WorkloadIdentity, Choose(environment, WorkloadVariables));
    }

    [Theory]
    [InlineData("AZURE_FEDERATED_TOKEN_FILE")]
    [InlineData("AZURE_CLIENT_ID")]
    [InlineData("AZURE_TENANT_ID")]
    public void Outside_development_one_missing_workload_variable_means_a_managed_identity(string missing)
    {
        var variables = new Dictionary<string, string?>(WorkloadVariables) { [missing] = " " };

        Assert.Equal(CredentialKind.ManagedIdentity, Choose("Production", variables));
    }

    [Fact]
    public void Outside_development_without_workload_variables_a_managed_identity_is_used()
    {
        Assert.Equal(CredentialKind.ManagedIdentity, Choose("Production"));
        Assert.Equal(CredentialKind.ManagedIdentity, Choose("Production", new Dictionary<string, string?> { ["AZURE_CLIENT_ID"] = "client" }));
    }

    [Theory]
    [InlineData("Production")]
    [InlineData("Staging")]
    [InlineData(null)]
    public void The_default_chain_is_never_chosen_outside_development(string? environment)
    {
        Assert.NotEqual(CredentialKind.Default, Choose(environment));
        Assert.NotEqual(CredentialKind.Default, Choose(environment, WorkloadVariables));
    }
}

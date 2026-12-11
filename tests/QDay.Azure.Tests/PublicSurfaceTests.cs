// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Reflection;

using QDay.Azure.DependencyInjection;

namespace QDay.Azure.Tests;

/// <summary>Section 2: the public surface of QDay.Azure is exactly what the contract lists. Everything else is internal.</summary>
public class PublicSurfaceTests
{
    private static string Describe(MethodBase member) =>
        member.Name + "(" + string.Join(", ", member.GetParameters().Select(parameter => parameter.ParameterType.Name)) + ")";

    private static string[] DeclaredPublicMembers(Type type) =>
    [
        .. type.GetMembers(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly)
            .Where(member => member is not MethodBase { IsSpecialName: true, IsConstructor: false })
            .Select(member => member is MethodBase method ? Describe(method) : member.Name)
            .Order(StringComparer.Ordinal),
    ];

    [Fact]
    public void The_exported_types_are_exactly_the_types_of_the_contract()
    {
        string[] expected =
        [
            "QDay.Azure.AzureClientKind",
            "QDay.Azure.AzureKeyVault",
            "QDay.Azure.AzureKeyVaultScanner",
            "QDay.Azure.AzureScanOptions",
            "QDay.Azure.AzureScanProvider",
            "QDay.Azure.AzureScanTarget",
            "QDay.Azure.AzureScanTargetKind",
            "QDay.Azure.DependencyInjection.QDayAzureBuilderExtensions",
            "QDay.Azure.KeyVaultCertificateScan",
            "QDay.Azure.KeyVaultKeyScan",
            "QDay.Azure.ReadOnlyGuardException",
            "QDay.Azure.ScannedCertificate",
            "QDay.Azure.ScannedKey",
        ];

        var exported = typeof(AzureScanProvider).Assembly.GetExportedTypes().Select(type => type.FullName!).Order(StringComparer.Ordinal);

        Assert.Equal(expected, exported);
    }

    [Fact]
    public void The_scanner_reads_keys_with_two_overloads_next_to_the_certificate_methods()
    {
        Assert.Equal(
            [
                ".ctor(AzureScanOptions, FindingEvaluator, ILoggerFactory)",
                ".ctor(TokenCredential)",
                "GetCertificatesAsync(AzureKeyVault, CancellationToken)",
                "GetCertificatesAsync(Uri, CancellationToken)",
                "GetKeyVaultsAsync(String, CancellationToken)",
                "GetKeysAsync(AzureKeyVault, CancellationToken)",
                "GetKeysAsync(Uri, CancellationToken)",
                "GetVulnerableCertificatesAsync(AzureKeyVault, FindingPriority, CancellationToken)",
                "GetVulnerableCertificatesAsync(Uri, FindingPriority, CancellationToken)",
            ],
            DeclaredPublicMembers(typeof(AzureKeyVaultScanner)));
    }

    // A record also has the members that the compiler writes (Equals, the copy constructor, Deconstruct and so on); the contract is its properties.
    private static string[] PublicProperties(Type type) =>
        [.. type.GetProperties(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly).Select(property => property.Name).Where(name => name != "EqualityContract").Order(StringComparer.Ordinal)];

    [Fact]
    public void The_key_scan_and_the_scanned_key_have_the_properties_of_the_contract_and_nothing_else()
    {
        Assert.Equal(["CertificateKeysSkipped", "IsComplete", "Keys", "KeysExamined", "Skipped", "Vault"], PublicProperties(typeof(KeyVaultKeyScan)));
        Assert.Equal(["Asset", "Findings", "IsQuantumSafe", "Priority", "Safety", "Score"], PublicProperties(typeof(ScannedKey)));
    }

    [Fact]
    public void The_client_kinds_are_the_resource_manager_and_the_two_vault_clients_with_stable_numbers()
    {
        Assert.Equal(
            [("ResourceManager", 0), ("KeyVaultCertificates", 1), ("KeyVaultKeys", 2)],
            Enum.GetValues<AzureClientKind>().Select(kind => (kind.ToString(), (int)kind)));
    }

    [Fact]
    public void The_provider_has_the_constructor_and_the_members_of_the_contract_and_nothing_else()
    {
        Assert.Equal(
            [
                ".ctor(AzureScanOptions)",
                "Analyzers",
                "DescribePermissions()",
                "Id",
                "Name",
                "ResolveScopesAsync(ScopeResolutionContext, CancellationToken)",
            ],
            DeclaredPublicMembers(typeof(AzureScanProvider)));
    }

    [Fact]
    public void The_dependency_injection_extensions_are_the_three_overloads_of_the_contract()
    {
        Assert.Equal(
            [
                "AddAzure(QDayBuilder)",
                "AddAzure(QDayBuilder, Action`1)",
                "AddAzure(QDayBuilder, Action`2)",
            ],
            DeclaredPublicMembers(typeof(QDayAzureBuilderExtensions)));
    }
}

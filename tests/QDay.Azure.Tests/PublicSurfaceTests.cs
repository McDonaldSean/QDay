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
            "QDay.Azure.AzureCloud",
            "QDay.Azure.AzureKeyVault",
            "QDay.Azure.AzureKeyVaultScanner",
            "QDay.Azure.AzureScanOptions",
            "QDay.Azure.AzureScanProvider",
            "QDay.Azure.AzureScanTarget",
            "QDay.Azure.AzureScanTargetKind",
            "QDay.Azure.DependencyInjection.QDayAzureBuilderExtensions",
            "QDay.Azure.KeyVaultCertificateScan",
            "QDay.Azure.ReadOnlyGuardException",
            "QDay.Azure.ScannedCertificate",
        ];

        var exported = typeof(AzureScanProvider).Assembly.GetExportedTypes().Select(type => type.FullName!).Order(StringComparer.Ordinal);

        Assert.Equal(expected, exported);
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

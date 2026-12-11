// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.ResourceManager;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>
/// The environments the tests use. A theory names a built-in environment with a short text (<see cref="Public"/>, <see cref="UsGovernment"/>, <see cref="China"/>),
/// because an <c>ArmEnvironment</c> is not a value that xUnit can keep in theory data. The custom environment is made up and lives under <c>contoso.example</c>.
/// </summary>
internal static class TestEnvironments
{
    /// <summary>The name of the public cloud in theory data.</summary>
    public const string Public = "public";

    /// <summary>The name of the US Government cloud in theory data.</summary>
    public const string UsGovernment = "usgov";

    /// <summary>The name of the China cloud in theory data.</summary>
    public const string China = "china";

    /// <summary>The Resource Manager host of the custom environment.</summary>
    public const string CustomHost = "management.contoso.example";

    /// <summary>The vault suffix of the custom environment.</summary>
    public const string CustomSuffix = "vault.contoso.example";

    /// <summary>Gets the three names of the built-in environments.</summary>
    public static IReadOnlyList<string> BuiltInNames { get; } = [Public, UsGovernment, China];

    /// <summary>Gets the custom environment: an <c>ArmEnvironment</c> that is none of the built-in ones.</summary>
    public static ArmEnvironment Custom { get; } = new(new Uri("https://management.contoso.example"), "https://management.contoso.example");

    /// <summary>Gets the custom environment, validated, with <see cref="CustomSuffix"/>.</summary>
    public static ResolvedEnvironment CustomResolved { get; } = ResolvedEnvironment.Create(Custom, CustomSuffix, "environment");

    /// <summary>Returns the SDK value of a built-in environment.</summary>
    /// <param name="name">One of <see cref="Public"/>, <see cref="UsGovernment"/> and <see cref="China"/>.</param>
    /// <returns>The value.</returns>
    public static ArmEnvironment Arm(string name) => name switch
    {
        Public => ArmEnvironment.AzurePublicCloud,
        UsGovernment => ArmEnvironment.AzureGovernment,
        China => ArmEnvironment.AzureChina,
        _ => throw new ArgumentOutOfRangeException(nameof(name), name, "Not a built-in environment of the tests."),
    };

    /// <summary>Returns the validated form of a built-in environment.</summary>
    /// <param name="name">One of <see cref="Public"/>, <see cref="UsGovernment"/> and <see cref="China"/>.</param>
    /// <returns>The value.</returns>
    public static ResolvedEnvironment Resolved(string name) => name switch
    {
        Public => ResolvedEnvironment.Public,
        UsGovernment => ResolvedEnvironment.UsGovernment,
        China => ResolvedEnvironment.China,
        _ => throw new ArgumentOutOfRangeException(nameof(name), name, "Not a built-in environment of the tests."),
    };
}

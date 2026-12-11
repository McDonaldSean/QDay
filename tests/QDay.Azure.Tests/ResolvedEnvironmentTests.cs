// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Identity;
using Azure.ResourceManager;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>The environment that the rest of the provider reads: what it holds for the built-in values, and every rule of its validation.</summary>
public class ResolvedEnvironmentTests
{
    [Theory]
    [InlineData(TestEnvironments.Public, "management.azure.com", "vault.azure.net")]
    [InlineData(TestEnvironments.UsGovernment, "management.usgovcloudapi.net", "vault.usgovcloudapi.net")]
    [InlineData(TestEnvironments.China, "management.chinacloudapi.cn", "vault.azure.cn")]
    public void Each_built_in_environment_has_its_hosts(string name, string resourceManagerHost, string vaultSuffix)
    {
        var environment = TestEnvironments.Resolved(name);

        Assert.Equal(resourceManagerHost, environment.ResourceManagerHost);
        Assert.Equal(vaultSuffix, environment.VaultSuffix);
        Assert.Equal(TestEnvironments.Arm(name), environment.ArmEnvironment);
        Assert.Equal(TestEnvironments.Arm(name).DefaultScope, environment.ResourceManagerScope);
        Assert.Equal(["https://" + vaultSuffix + "/.default", "https://" + vaultSuffix + "//.default"], environment.KeyVaultScopes);
    }

    [Fact]
    public void Each_built_in_environment_has_its_authority_host()
    {
        Assert.Equal(AzureAuthorityHosts.AzurePublicCloud, ResolvedEnvironment.Public.AuthorityHost);
        Assert.Equal(AzureAuthorityHosts.AzureGovernment, ResolvedEnvironment.UsGovernment.AuthorityHost);
        Assert.Equal(AzureAuthorityHosts.AzureChina, ResolvedEnvironment.China.AuthorityHost);
    }

    [Fact]
    public void An_environment_that_is_not_there_or_not_known_is_refused_or_has_no_authority()
    {
        // default(ArmEnvironment) is refused with an ArgumentException and no other exception: it holds nothing, and comparing it with itself would throw.
        var exception = Assert.Throws<ArgumentException>(() => ResolvedEnvironment.Create(default, null, "options"));
        Assert.Contains("ArmEnvironment", exception.Message, StringComparison.Ordinal);
        Assert.Throws<ArgumentException>(() => ResolvedEnvironment.Create(default, "vault.contoso.example", "options"));

        // Germany is an environment that QDay does not know: it needs a suffix, and then it has no authority host.
        Assert.Throws<ArgumentException>(() => ResolvedEnvironment.Create(ArmEnvironment.AzureGermany, null, "options"));
        Assert.Null(ResolvedEnvironment.Create(ArmEnvironment.AzureGermany, "vault.contoso.example", "options").AuthorityHost);
        Assert.Null(TestEnvironments.CustomResolved.AuthorityHost);
    }

    [Fact]
    public void The_three_built_in_environments_are_all_known_and_all_different()
    {
        Assert.Equal(3, TestEnvironments.BuiltInNames.Count);
        Assert.Equal(3, TestEnvironments.BuiltInNames.Select(name => TestEnvironments.Resolved(name).ResourceManagerHost).Distinct(StringComparer.Ordinal).Count());
        Assert.Equal(3, TestEnvironments.BuiltInNames.Select(name => TestEnvironments.Resolved(name).VaultSuffix).Distinct(StringComparer.Ordinal).Count());
        Assert.All(TestEnvironments.BuiltInNames, name => Assert.NotNull(TestEnvironments.Resolved(name).AuthorityHost));
    }

    [Fact]
    public void The_custom_environment_holds_its_own_hosts_and_scopes()
    {
        var environment = TestEnvironments.CustomResolved;

        Assert.Equal("management.contoso.example", environment.ResourceManagerHost);
        Assert.Equal("https://management.contoso.example/.default", environment.ResourceManagerScope);
        Assert.Equal("vault.contoso.example", environment.VaultSuffix);
        Assert.Equal(["https://vault.contoso.example/.default", "https://vault.contoso.example//.default"], environment.KeyVaultScopes);
        Assert.Equal(TestEnvironments.Custom, environment.ArmEnvironment);
    }

    [Theory]
    [InlineData("https://management.contoso.example")]
    [InlineData("https://management.contoso.example/")]
    [InlineData("https://management.contoso.example:443/")]
    [InlineData("https://MANAGEMENT.Contoso.Example/")]
    public void An_endpoint_that_is_https_on_the_default_port_with_no_path_is_accepted_and_its_host_is_lower_case(string endpoint)
    {
        var environment = ResolvedEnvironment.Create(new ArmEnvironment(new Uri(endpoint), "https://management.contoso.example"), "vault.contoso.example", "options");

        Assert.Equal("management.contoso.example", environment.ResourceManagerHost);
    }

    [Theory]
    [InlineData("http://management.contoso.example/", "must use https.")]
    [InlineData("http://management.contoso.example:443/", "must use https.")]
    [InlineData("ftp://management.contoso.example:443/", "must use https.")]
    [InlineData("https://management.contoso.example:8443/", "another port")]
    [InlineData("https://management.contoso.example:444/", "another port")]
    [InlineData("https://management.contoso.example/subscriptions", "path")]
    [InlineData("https://management.contoso.example//", "path")]
    [InlineData("https://management.contoso.example/?api-version=1", "query")]
    [InlineData("https://management.contoso.example/#fragment", "fragment")]
    [InlineData("https://alice:s3cret@management.contoso.example/", "user information")]
    [InlineData("ftp://management.contoso.example/", "must use https.")]
    [InlineData("https://m\u00e4nagement.contoso.example/", "ASCII")]
    [InlineData("https://management.contoso.example/\u00e9", "ASCII")]
    public void An_endpoint_that_breaks_a_rule_is_refused_and_the_message_names_the_endpoint(string endpoint, string reason)
    {
        var environment = new ArmEnvironment(new Uri(endpoint), "https://management.contoso.example");

        var exception = Assert.Throws<ArgumentException>(() => ResolvedEnvironment.Create(environment, "vault.contoso.example", "options"));

        Assert.Equal("options", exception.ParamName);
        Assert.Contains("ArmEnvironment.Endpoint", exception.Message, StringComparison.Ordinal);
        Assert.Contains(reason, exception.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("s3cret", exception.Message, StringComparison.Ordinal);
    }

    private const string HostMessage = "ArmEnvironment.Endpoint must have a host that is a DNS name of two or more labels (a-z, 0-9 and -) without a trailing dot.";

    [Theory]
    [InlineData("contoso.example")]
    [InlineData("vault.contoso.example")]
    [InlineData(null)]
    public void An_endpoint_whose_host_ends_with_a_dot_is_refused_for_every_suffix(string? suffix)
    {
        // With the suffix contoso.example, the host "management.contoso.example." would not be seen as a vault host by the collision rules.
        var environment = new ArmEnvironment(new Uri("https://management.contoso.example./"), "https://management.contoso.example");

        var exception = Assert.Throws<ArgumentException>(() => ResolvedEnvironment.Create(environment, suffix, "options"));

        Assert.Equal("options", exception.ParamName);
        Assert.StartsWith(HostMessage, exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("https://[::1]/")]
    [InlineData("https://management/")]
    public void An_endpoint_whose_host_is_an_ipv6_literal_or_has_one_label_is_refused(string endpoint)
    {
        var environment = new ArmEnvironment(new Uri(endpoint), "https://management.contoso.example");

        var exception = Assert.Throws<ArgumentException>(() => ResolvedEnvironment.Create(environment, "vault.contoso.example", "options"));

        Assert.StartsWith(HostMessage, exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("https://management.contoso.example/")]
    [InlineData("https://MANAGEMENT.Contoso.Example")]
    public void An_endpoint_whose_host_is_a_dns_name_without_a_trailing_dot_is_still_accepted(string endpoint)
    {
        var environment = new ArmEnvironment(new Uri(endpoint), "https://management.contoso.example");

        Assert.Equal("management.contoso.example", ResolvedEnvironment.Create(environment, "vault.contoso.example", "options").ResourceManagerHost);
    }

    [Fact]
    public void A_relative_endpoint_is_refused()
    {
        // The SDK accepts it in the constructor, QDay does not.
        var environment = new ArmEnvironment(new Uri("/management", UriKind.Relative), "https://management.contoso.example");

        var exception = Assert.Throws<ArgumentException>(() => ResolvedEnvironment.Create(environment, "vault.contoso.example", "options"));

        Assert.Contains("ArmEnvironment.Endpoint", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("https://management.contoso.example x", "an inner space")]
    [InlineData("https://management.contoso.example\tx", "a tab")]
    [InlineData("https://management.contoso.example\nx", "a line feed")]
    [InlineData("https://management.contoso.example\0x", "NUL")]
    [InlineData("https://management.contoso.example\u007fx", "DEL")]
    [InlineData("https://management.contoso.example\u00e9x", "a character above ASCII")]
    public void An_audience_with_a_character_outside_the_printable_ascii_range_is_refused_with_one_message_that_does_not_print_it(string audience, string why)
    {
        // The SDK constructor accepts every one of these: only an empty or white-space audience is refused there.
        var environment = new ArmEnvironment(new Uri("https://management.contoso.example"), audience);

        var exception = Assert.Throws<ArgumentException>(() => ResolvedEnvironment.Create(environment, "vault.contoso.example", "options"));

        Assert.Equal("options", exception.ParamName);
        Assert.True(exception.Message.StartsWith("ArmEnvironment.Audience must hold only printable ASCII characters without white space.", StringComparison.Ordinal), why);
        Assert.DoesNotContain("contoso", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("https://management.contoso.example")]
    [InlineData("https://management.contoso.example/")]
    [InlineData("!")]
    [InlineData("~")]
    [InlineData("api://00000000-0000-0000-0000-000000000001")]
    public void An_audience_of_printable_ascii_characters_without_white_space_is_accepted(string audience)
    {
        var environment = new ArmEnvironment(new Uri("https://management.contoso.example"), audience);

        Assert.Equal(audience + "/.default", ResolvedEnvironment.Create(environment, "vault.contoso.example", "options").ResourceManagerScope);
    }

    [Theory]
    [InlineData(" ")]
    [InlineData("")]
    public void The_sdk_itself_refuses_an_audience_that_is_empty_or_white_space(string audience)
    {
        Assert.Throws<ArgumentException>(() => new ArmEnvironment(new Uri("https://management.contoso.example"), audience));
    }

    [Theory]
    [InlineData("vault.contoso.example", "vault.contoso.example")]
    [InlineData(".vault.contoso.example", "vault.contoso.example")]
    [InlineData("VAULT.Contoso.EXAMPLE", "vault.contoso.example")]
    [InlineData(".Vault.Contoso.Example", "vault.contoso.example")]
    [InlineData("a.b", "a.b")]
    [InlineData("0.9", "0.9")]
    [InlineData("a-b.c-d.e", "a-b.c-d.e")]
    [InlineData("xn--vault.contoso.example", "xn--vault.contoso.example")]
    public void A_good_suffix_is_accepted_without_a_leading_dot_and_in_lower_case(string suffix, string expected)
    {
        var environment = ResolvedEnvironment.Create(TestEnvironments.Custom, suffix, "options");

        Assert.Equal(expected, environment.VaultSuffix);
        Assert.Equal(["https://" + expected + "/.default", "https://" + expected + "//.default"], environment.KeyVaultScopes);
    }

    [Fact]
    public void The_longest_label_and_the_longest_suffix_are_accepted_and_one_more_is_not()
    {
        var label63 = new string('a', 63);
        var label64 = new string('a', 64);
        var suffix200 = label63 + "." + label63 + "." + label63 + "." + new string('b', 8);
        var suffix201 = suffix200 + "b";

        Assert.Equal(200, suffix200.Length);
        Assert.Equal(label63 + ".example", ResolvedEnvironment.Create(TestEnvironments.Custom, label63 + ".example", "options").VaultSuffix);
        Assert.Equal(suffix200, ResolvedEnvironment.Create(TestEnvironments.Custom, suffix200, "options").VaultSuffix);
        Assert.Equal(suffix200, ResolvedEnvironment.Create(TestEnvironments.Custom, "." + suffix200, "options").VaultSuffix);
        Assert.Throws<ArgumentException>(() => ResolvedEnvironment.Create(TestEnvironments.Custom, label64 + ".example", "options"));
        Assert.Throws<ArgumentException>(() => ResolvedEnvironment.Create(TestEnvironments.Custom, suffix201, "options"));
        Assert.Throws<ArgumentException>(() => ResolvedEnvironment.Create(TestEnvironments.Custom, "." + suffix201, "options"));
    }

    [Theory]
    [InlineData("", "empty text")]
    [InlineData(".", "a lone dot")]
    [InlineData(" ", "white space")]
    [InlineData("   ", "white space")]
    [InlineData("vault.contoso.example ", "trailing white space")]
    [InlineData(" vault.contoso.example", "leading white space")]
    [InlineData("vault. contoso.example", "inner white space")]
    [InlineData("vault.contoso.example\n", "a line end")]
    [InlineData("vault", "one label")]
    [InlineData(".vault", "one label with a dot")]
    [InlineData("vault.", "trailing dot")]
    [InlineData("vault.contoso.example.", "trailing dot")]
    [InlineData("..vault.contoso.example", "two leading dots")]
    [InlineData("vault..contoso.example", "empty label")]
    [InlineData("-vault.contoso.example", "label starting with a hyphen")]
    [InlineData("vault-.contoso.example", "label ending with a hyphen")]
    [InlineData("vault.-contoso.example", "label starting with a hyphen")]
    [InlineData("vault.contoso.example-", "label ending with a hyphen")]
    [InlineData("https://vault.contoso.example", "a scheme")]
    [InlineData("https://vault.contoso.example/", "a scheme and a slash")]
    [InlineData("//vault.contoso.example", "a leading slash")]
    [InlineData("vault.contoso.example/", "a slash")]
    [InlineData("vault.contoso.example/path", "a path")]
    [InlineData("vault.contoso.example:443", "a port")]
    [InlineData("vault.contoso.example:", "a colon")]
    [InlineData("*.vault.contoso.example", "a wildcard")]
    [InlineData("vault.*.example", "a wildcard")]
    [InlineData("vault.contoso.example?x", "a query")]
    [InlineData("user@vault.contoso.example", "user information")]
    [InlineData("va_ult.contoso.example", "an underscore")]
    [InlineData("vault.contoso.ex\u00e4mple", "a character outside ASCII")]
    [InlineData("vault.contoso.\u212Aexample", "a Kelvin sign that lower-cases to k")]
    [InlineData("vault.contoso.exampl\u0435", "a Cyrillic look-alike")]
    public void A_bad_suffix_is_refused_and_the_message_names_it(string suffix, string why)
    {
        var exception = Assert.Throws<ArgumentException>(() => ResolvedEnvironment.Create(TestEnvironments.Custom, suffix, "options"));

        Assert.Equal("options", exception.ParamName);
        Assert.True(exception.Message.Contains("KeyVaultDnsSuffix", StringComparison.Ordinal), why);
    }

    [Fact]
    public void A_suffix_that_is_the_resource_manager_host_is_refused()
    {
        var exception = Assert.Throws<ArgumentException>(() => ResolvedEnvironment.Create(TestEnvironments.Custom, "management.contoso.example", "options"));

        Assert.Contains("KeyVaultDnsSuffix", exception.Message, StringComparison.Ordinal);
        Assert.Contains("Resource Manager host", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("vault.management.contoso.example")]
    [InlineData("a.b.management.contoso.example")]
    [InlineData(".Vault.Management.Contoso.Example")]
    public void A_suffix_under_the_resource_manager_host_is_refused(string suffix)
    {
        var exception = Assert.Throws<ArgumentException>(() => ResolvedEnvironment.Create(TestEnvironments.Custom, suffix, "options"));

        Assert.Contains("Resource Manager host", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("https://management.vault.contoso.example", "vault.contoso.example")]
    [InlineData("https://management.contoso.example", "contoso.example")]
    [InlineData("https://abc.vault.azure.net", "vault.azure.net")]
    public void A_resource_manager_host_that_is_a_vault_host_of_the_suffix_is_refused(string endpoint, string suffix)
    {
        var environment = new ArmEnvironment(new Uri(endpoint), endpoint);

        var exception = Assert.Throws<ArgumentException>(() => ResolvedEnvironment.Create(environment, suffix, "options"));

        Assert.Contains("Resource Manager host", exception.Message, StringComparison.Ordinal);
        Assert.Contains("vault host", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("https://management.contoso.example", "vault.contoso.example")]
    [InlineData("https://management.contoso.example", "vaults.example")]
    [InlineData("https://a.management.vault.contoso.example", "vault.contoso.example")]
    [InlineData("https://management.vault.contoso.example", "contoso.example")]
    public void A_resource_manager_host_and_a_suffix_that_do_not_collide_are_accepted(string endpoint, string suffix)
    {
        var environment = new ArmEnvironment(new Uri(endpoint), endpoint);

        // "a.management.vault.contoso.example" is not a vault host of "vault.contoso.example": a vault name is one label.
        // "management.vault.contoso.example" with the suffix "contoso.example" is not one either: "vault" and "management" are two labels.
        _ = ResolvedEnvironment.Create(environment, suffix, "options");
    }

    [Theory]
    [InlineData("kv-qday-main.vault.contoso.example", true)]
    [InlineData("abc.vault.contoso.example", true)]
    [InlineData("kv-qday-main.vault.azure.net", false)]
    [InlineData("kv-qday-main.management.contoso.example", false)]
    [InlineData("management.contoso.example", false)]
    [InlineData("a.b.vault.contoso.example", false)]
    [InlineData("kv-qday-mainvault.contoso.example", false)]
    [InlineData("kv-qday-main.vault.contoso.example.", false)]
    [InlineData("KV-QDAY-MAIN.vault.contoso.example", false)]
    public void IsVaultHost_is_exactly_a_vault_name_and_the_suffix(string host, bool expected)
    {
        Assert.Equal(expected, TestEnvironments.CustomResolved.IsVaultHost(host));
    }

    [Fact]
    public void IsSameAs_compares_the_endpoint_and_the_audience_exactly_and_never_throws()
    {
        var environment = TestEnvironments.CustomResolved;

        Assert.True(environment.IsSameAs(TestEnvironments.Custom));
        Assert.True(environment.IsSameAs(new ArmEnvironment(new Uri("https://management.contoso.example/"), "https://management.contoso.example")));
        Assert.True(environment.IsSameAs(new ArmEnvironment(new Uri("https://MANAGEMENT.contoso.example/"), "https://management.contoso.example")));
        Assert.False(environment.IsSameAs(new ArmEnvironment(new Uri("https://management.contoso.example"), "https://management.contoso.example/")));
        Assert.False(environment.IsSameAs(ArmEnvironment.AzurePublicCloud));
        Assert.False(environment.IsSameAs(null));
        Assert.False(environment.IsSameAs(default(ArmEnvironment)));
        Assert.False(ResolvedEnvironment.Public.IsSameAs(default(ArmEnvironment)));

        // The SDK's == ignores user information and a fragment; IsSameAs does not.
        var withUser = new ArmEnvironment(new Uri("https://user@management.contoso.example/"), "https://management.contoso.example");
        var withFragment = new ArmEnvironment(new Uri("https://management.contoso.example/#x"), "https://management.contoso.example");
        Assert.True(withUser == TestEnvironments.Custom);
        Assert.True(withFragment == TestEnvironments.Custom);
        Assert.False(environment.IsSameAs(withUser));
        Assert.False(environment.IsSameAs(withFragment));

        // A relative endpoint has no AbsoluteUri: it is not the same, and nothing is thrown.
        Assert.False(environment.IsSameAs(new ArmEnvironment(new Uri("/management", UriKind.Relative), "https://management.contoso.example")));
    }
}

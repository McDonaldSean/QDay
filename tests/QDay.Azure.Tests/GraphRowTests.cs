// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

public class GraphRowTests
{
    private const string Sub = "11111111-1111-1111-1111-111111111111";

    [Fact]
    public void GetString_reads_strings_and_treats_the_empty_string_as_absent()
    {
        var row = FixtureJson.Parse("""{"a":"text","empty":"","number":5,"nothing":null,"flag":true,"array":[],"object":{}}""");

        Assert.Equal("text", GraphJson.GetString(row, "a"));
        Assert.Null(GraphJson.GetString(row, "empty"));
        Assert.Null(GraphJson.GetString(row, "number"));
        Assert.Null(GraphJson.GetString(row, "nothing"));
        Assert.Null(GraphJson.GetString(row, "flag"));
        Assert.Null(GraphJson.GetString(row, "array"));
        Assert.Null(GraphJson.GetString(row, "object"));
        Assert.Null(GraphJson.GetString(row, "missing"));
        Assert.Null(GraphJson.GetString(row, "A"));
    }

    [Theory]
    [InlineData("5")]
    [InlineData("\"text\"")]
    [InlineData("[]")]
    [InlineData("null")]
    public void The_readers_return_null_for_a_row_that_is_not_an_object(string json)
    {
        var row = FixtureJson.Parse(json);

        Assert.Null(GraphJson.GetString(row, "a"));
        Assert.Null(GraphJson.GetBoolean(row, "a"));
    }

    [Theory]
    [InlineData("true", true)]
    [InlineData("false", false)]
    [InlineData("1", true)]
    [InlineData("0", false)]
    [InlineData("1.0", true)]
    [InlineData("0.0", false)]
    [InlineData("\"true\"", true)]
    [InlineData("\"True\"", true)]
    [InlineData("\"TRUE\"", true)]
    [InlineData("\"false\"", false)]
    [InlineData("\"False\"", false)]
    [InlineData("\"FALSE\"", false)]
    [InlineData("\"1\"", true)]
    [InlineData("\"0\"", false)]
    [InlineData("2", null)]
    [InlineData("-1", null)]
    [InlineData("0.5", null)]
    [InlineData("\"yes\"", null)]
    [InlineData("\"\"", null)]
    [InlineData("\" true\"", null)]
    [InlineData("\"01\"", null)]
    [InlineData("null", null)]
    [InlineData("[]", null)]
    [InlineData("{}", null)]
    [InlineData("[true]", null)]
    public void GetBoolean_accepts_the_forms_resource_graph_uses(string json, bool? expected)
    {
        var row = FixtureJson.Parse($$"""{"flag":{{json}}}""");

        Assert.Equal(expected, GraphJson.GetBoolean(row, "flag"));
    }

    [Fact]
    public void GetBoolean_is_null_when_the_property_is_absent()
    {
        Assert.Null(GraphJson.GetBoolean(FixtureJson.Parse("{}"), "flag"));
    }

    [Fact]
    public void The_five_recorded_vaults_are_read_in_order_with_every_value()
    {
        var vaults = VaultRecord.ReadAll(FixtureJson.Rows("graph-vaults-all"), ResolvedEnvironment.Public, out var dropped);

        Assert.Equal(0, dropped);
        Assert.Equal(["kv-qday-main", "kv-qday-firewall", "kv-qday-private", "kv-qday-policy", "kv-qday-rbac"], vaults.Select(v => v.Name));
        Assert.Equal(
            [
                "https://kv-qday-main.vault.azure.net/",
                "https://kv-qday-firewall.vault.azure.net/",
                "https://kv-qday-private.vault.azure.net/",
                "https://kv-qday-policy.vault.azure.net/",
                "https://kv-qday-rbac.vault.azure.net/",
            ],
            vaults.Select(v => v.VaultUri?.AbsoluteUri));

        // The values 1 and 0 of tobool(...) are read as booleans: the policy vault is the only one without RBAC.
        Assert.Equal([true, true, true, false, true], vaults.Select(v => v.RbacAuthorization));

        Assert.All(vaults, v =>
        {
            Assert.Equal(Sub, v.SubscriptionId);
            Assert.Equal("22222222-2222-2222-2222-222222222222", v.TenantId);
            Assert.Equal("westus", v.Location);
            Assert.StartsWith($"/subscriptions/{Sub}/resourceGroups/", v.Id, StringComparison.Ordinal);
            Assert.EndsWith("/providers/Microsoft.KeyVault/vaults/" + v.Name, v.Id, StringComparison.Ordinal);
        });

        Assert.Equal(["rg-qday-main", "rg-qday-sandbox", "rg-qday-sandbox", "rg-qday-sandbox", "rg-qday-sandbox"], vaults.Select(v => v.ResourceGroup));
        Assert.Equal(["Enabled", "Enabled", "Disabled", "Enabled", "Enabled"], vaults.Select(v => v.PublicNetworkAccess));

        // An absent string ("") is null.
        Assert.Equal(["Allow", "Deny", null, null, null], vaults.Select(v => v.NetworkDefaultAction));
    }

    [Theory]
    [InlineData(TestEnvironments.UsGovernment)]
    [InlineData(TestEnvironments.China)]
    public void A_vault_uri_of_another_environment_becomes_null_and_the_row_is_kept(string environment)
    {
        var vaults = VaultRecord.ReadAll(FixtureJson.Rows("graph-vaults-all"), TestEnvironments.Resolved(environment), out var dropped);

        Assert.Equal(0, dropped);
        Assert.Equal(5, vaults.Count);
        Assert.All(vaults, v => Assert.Null(v.VaultUri));
        Assert.Equal("kv-qday-main", vaults[0].Name);
    }

    [Theory]
    [InlineData("https://kv-x.vault.azure.net/", "https://kv-x.vault.azure.net/")]
    [InlineData("https://kv-x.vault.azure.net", "https://kv-x.vault.azure.net/")]
    [InlineData("https://KV-X.vault.azure.net:443/", "https://kv-x.vault.azure.net/")]
    [InlineData("http://kv-x.vault.azure.net/", null)]
    [InlineData("https://kv-x.vault.azure.net/certificates", null)]
    [InlineData("https://kv-x.vault.azure.net/?a=b", null)]
    [InlineData("https://kv-x.vault.azure.net:8443/", null)]
    [InlineData("https://evil.example/", null)]
    [InlineData("https://kv-x.vault.azure.net.evil.example/", null)]
    [InlineData("https://kv-x.vault.usgovcloudapi.net/", null)]
    [InlineData("https://\u212Av-x.vault.azure.net/", null)]
    [InlineData("not a uri", null)]
    [InlineData("", null)]
    [InlineData("/subscriptions/x", null)]
    public void The_vault_uri_must_be_a_valid_vault_uri_of_the_cloud(string vaultUri, string? expected)
    {
        var row = FixtureJson.Parse($$"""{"id":"/subscriptions/{{Sub}}/x","subscriptionId":"{{Sub}}","vaultUri":"{{vaultUri}}"}""");

        Assert.True(VaultRecord.TryRead(row, ResolvedEnvironment.Public, out var vault));

        Assert.Equal(expected, vault.VaultUri?.AbsoluteUri);
    }

    [Fact]
    public void A_missing_vault_uri_is_null()
    {
        var row = FixtureJson.Parse($$"""{"id":"/subscriptions/{{Sub}}/x","subscriptionId":"{{Sub}}"}""");

        Assert.True(VaultRecord.TryRead(row, ResolvedEnvironment.Public, out var vault));
        Assert.Null(vault.VaultUri);
        Assert.Null(vault.RbacAuthorization);
        Assert.Null(vault.TenantId);
        Assert.Null(vault.Location);
        Assert.Null(vault.ResourceGroup);
        Assert.Null(vault.PublicNetworkAccess);
        Assert.Null(vault.NetworkDefaultAction);
    }

    [Fact]
    public void The_subscription_id_of_a_vault_is_lower_case()
    {
        var upper = Sub.Replace('1', 'A');
        var row = FixtureJson.Parse($$"""{"id":"/subscriptions/{{upper}}/x","subscriptionId":"{{upper}}"}""");

        Assert.True(VaultRecord.TryRead(row, ResolvedEnvironment.Public, out var vault));

        Assert.Equal(Sub.Replace('1', 'a'), vault.SubscriptionId);
    }

    [Fact]
    public void The_name_of_a_vault_falls_back_to_the_last_segment_of_the_id()
    {
        var row = FixtureJson.Parse($$"""{"id":"/subscriptions/{{Sub}}/resourceGroups/g/providers/Microsoft.KeyVault/vaults/kv-from-id","subscriptionId":"{{Sub}}"}""");

        Assert.True(VaultRecord.TryRead(row, ResolvedEnvironment.Public, out var vault));
        Assert.Equal("kv-from-id", vault.Name);
    }

    [Fact]
    public void Rows_without_an_id_or_a_guid_subscription_id_are_dropped_and_counted()
    {
        var rows = FixtureJson.Parse($$"""
            [
              {"id":"/a","subscriptionId":"{{Sub}}"},
              {"name":"no-id","subscriptionId":"{{Sub}}"},
              {"id":"","subscriptionId":"{{Sub}}"},
              {"id":"/b"},
              {"id":"/c","subscriptionId":""},
              {"id":"/d","subscriptionId":"not-a-guid"},
              {"id":"/e","subscriptionId":42},
              7,
              "text",
              null,
              {"id":"/f","subscriptionId":"{{Sub}}"}
            ]
            """);

        var vaults = VaultRecord.ReadAll(rows, ResolvedEnvironment.Public, out var dropped);

        Assert.Equal(["/a", "/f"], vaults.Select(v => v.Id));
        Assert.Equal(9, dropped);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("null")]
    [InlineData("\"text\"")]
    [InlineData("5")]
    public void A_result_that_is_not_an_array_gives_no_rows(string json)
    {
        Assert.Empty(VaultRecord.ReadAll(FixtureJson.Parse(json), ResolvedEnvironment.Public, out var vaultsDropped));
        Assert.Empty(SubscriptionRecord.ReadAll(FixtureJson.Parse(json), out var subscriptionsDropped));
        Assert.Equal(0, vaultsDropped);
        Assert.Equal(0, subscriptionsDropped);
    }

    [Fact]
    public void The_recorded_subscription_is_read()
    {
        var subscriptions = SubscriptionRecord.ReadAll(FixtureJson.Rows("graph-subscriptions"), out var dropped);

        Assert.Equal(0, dropped);
        var subscription = Assert.Single(subscriptions);
        Assert.Equal(Sub, subscription.SubscriptionId);
        Assert.Equal("QDay Fixture Subscription", subscription.DisplayName);
        Assert.Equal("22222222-2222-2222-2222-222222222222", subscription.TenantId);
        Assert.Equal("Enabled", subscription.State);
    }

    [Fact]
    public void The_subscriptions_of_a_management_group_are_read()
    {
        var subscriptions = SubscriptionRecord.ReadAll(FixtureJson.Rows("graph-subscriptions-mg"), out var dropped);

        Assert.Equal(0, dropped);
        Assert.NotEmpty(subscriptions);
        Assert.All(subscriptions, s => Assert.Equal(s.SubscriptionId, s.SubscriptionId.ToLowerInvariant()));
    }

    [Fact]
    public void Subscription_rows_without_a_guid_are_dropped_and_the_rest_are_tolerated()
    {
        var upper = Sub.Replace('1', 'B');
        var rows = FixtureJson.Parse($$"""
            [
              {"subscriptionId":"{{upper}}","name":"","tenantId":"t","state":7},
              {"name":"no id"},
              {"subscriptionId":"nope"},
              {"subscriptionId":"{{Sub}}","name":"Second","state":"Disabled"}
            ]
            """);

        var subscriptions = SubscriptionRecord.ReadAll(rows, out var dropped);

        Assert.Equal(2, dropped);
        Assert.Equal(2, subscriptions.Count);
        Assert.Equal(Sub.Replace('1', 'b'), subscriptions[0].SubscriptionId);
        Assert.Null(subscriptions[0].DisplayName);
        Assert.Equal("t", subscriptions[0].TenantId);
        Assert.Null(subscriptions[0].State);
        Assert.Equal(("Second", "Disabled"), (subscriptions[1].DisplayName, subscriptions[1].State));
    }

    [Fact]
    public void The_vault_query_equals_the_recorded_one()
    {
        Assert.True(
            ResourceGraphQueries.Vaults == FixtureJson.Query("graph-vaults-all"),
            "The scanner's query and the recorded query differ. Change both and record the sandbox again.");
    }

    [Fact]
    public void The_subscription_query_equals_the_recorded_one()
    {
        Assert.True(
            ResourceGraphQueries.Subscriptions == FixtureJson.Query("graph-subscriptions"),
            "The scanner's query and the recorded query differ. Change both and record the sandbox again.");
    }

    [Theory]
    [InlineData("graph-vaults-page1")]
    [InlineData("graph-vaults-page2")]
    [InlineData("graph-vaults-page3")]
    [InlineData("graph-vaults-batch")]
    public void Every_recorded_vault_query_is_the_vault_query(string fixture)
    {
        Assert.True(
            ResourceGraphQueries.Vaults == FixtureJson.Query(fixture),
            "The scanner's query and the recorded query differ. Change both and record the sandbox again.");
    }

    [Theory]
    [InlineData("graph-subscriptions-mg")]
    [InlineData("graph-subscriptions-mg-missing")]
    public void Every_recorded_subscription_query_is_the_subscription_query(string fixture)
    {
        Assert.True(
            ResourceGraphQueries.Subscriptions == FixtureJson.Query(fixture),
            "The scanner's query and the recorded query differ. Change both and record the sandbox again.");
    }
}

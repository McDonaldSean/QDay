// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

public class GraphRowTests
{
    private const string VaultId = "/subscriptions/00000000-0000-0000-0000-00000000000a/resourceGroups/example-group/providers/Microsoft.KeyVault/vaults/example-vault";

    [Fact]
    public void A_complete_vault_row_is_read_into_every_field()
    {
        using var document = JsonDocument.Parse(
            $$"""
            {"id":"{{VaultId}}","name":"example-vault","location":"westus","resourceGroup":"example-group",
             "subscriptionId":"00000000-0000-0000-0000-00000000000A","tenantId":"00000000-0000-0000-0000-000000000002",
             "vaultUri":"https://example-vault.vault.azure.net/","enableRbacAuthorization":true,
             "publicNetworkAccess":"Disabled","networkDefaultAction":"Deny"}
            """);

        Assert.True(VaultRecord.TryRead(document.RootElement, ResolvedEnvironment.Public, out var record));

        Assert.Equal(
            new VaultRecord
            {
                Id = VaultId,
                Name = "example-vault",
                Location = "westus",
                ResourceGroup = "example-group",
                SubscriptionId = "00000000-0000-0000-0000-00000000000a",
                TenantId = "00000000-0000-0000-0000-000000000002",
                VaultUri = new Uri("https://example-vault.vault.azure.net/"),
                RbacAuthorization = true,
                PublicNetworkAccess = "Disabled",
                NetworkDefaultAction = "Deny",
            },
            record);
    }

    [Fact]
    public void A_row_without_an_id_is_dropped_and_read_all_counts_it()
    {
        using var document = JsonDocument.Parse(
            $$"""
            [{"id":"{{VaultId}}","subscriptionId":"00000000-0000-0000-0000-00000000000a"},
             {"name":"no-id","subscriptionId":"00000000-0000-0000-0000-00000000000a"}]
            """);

        var records = VaultRecord.ReadAll(document.RootElement, ResolvedEnvironment.Public, out var dropped);

        Assert.Equal("example-vault", Assert.Single(records).Name);
        Assert.Equal(1, dropped);
    }

    [Fact]
    public void A_text_that_is_too_long_or_holds_a_control_character_is_read_as_if_it_were_not_there()
    {
        var row = JsonSerializer.Serialize(new Dictionary<string, string>
        {
            ["long"] = new string('a', 2049),
            ["limit"] = new string('a', 2048),
            ["control"] = "before" + (char)7 + "after",
        });
        using var document = JsonDocument.Parse(row);

        Assert.Null(GraphJson.GetString(document.RootElement, "long"));
        Assert.Null(GraphJson.GetString(document.RootElement, "control"));
        Assert.Equal(2048, GraphJson.GetString(document.RootElement, "limit")?.Length);
    }

    [Fact]
    public void A_vault_uri_that_is_not_of_the_environments_suffix_is_left_out_and_the_row_is_still_read()
    {
        using var document = JsonDocument.Parse(
            $$"""{"id":"{{VaultId}}","subscriptionId":"00000000-0000-0000-0000-00000000000a","vaultUri":"https://example-vault.vault.usgovcloudapi.net/"}""");

        Assert.True(VaultRecord.TryRead(document.RootElement, ResolvedEnvironment.Public, out var record));

        Assert.Null(record.VaultUri);
        Assert.Equal("example-vault", record.Name);
    }

    [Fact]
    public void A_complete_subscription_row_is_read()
    {
        using var document = JsonDocument.Parse(
            """{"subscriptionId":"00000000-0000-0000-0000-00000000000A","name":"Example","tenantId":"00000000-0000-0000-0000-000000000002","state":"Enabled"}""");

        Assert.True(SubscriptionRecord.TryRead(document.RootElement, out var record));

        Assert.Equal(new SubscriptionRecord { SubscriptionId = "00000000-0000-0000-0000-00000000000a", DisplayName = "Example", TenantId = "00000000-0000-0000-0000-000000000002", State = "Enabled" }, record);
    }

    [Fact]
    public void A_subscription_row_without_a_guid_is_dropped_and_counted()
    {
        using var document = JsonDocument.Parse(
            """[{"subscriptionId":"00000000-0000-0000-0000-00000000000a"},{"subscriptionId":"not-a-guid","name":"Bad"}]""");

        var records = SubscriptionRecord.ReadAll(document.RootElement, out var dropped);

        Assert.Single(records);
        Assert.Equal(1, dropped);
    }

    [Fact]
    public void A_boolean_is_read_from_true_false_the_numbers_1_and_0_and_their_text()
    {
        using var document = JsonDocument.Parse("""{"a":true,"b":false,"c":1,"d":0,"e":"TRUE","f":"0"}""");

        string[] names = ["a", "b", "c", "d", "e", "f"];

        Assert.Equal([true, false, true, false, true, false], names.Select(name => GraphJson.GetBoolean(document.RootElement, name)));
    }

    [Fact]
    public void A_value_that_is_not_a_boolean_gives_null()
    {
        using var document = JsonDocument.Parse("""{"a":"maybe","b":2,"c":[true],"d":null}""");

        string[] names = ["a", "b", "c", "d", "absent"];

        Assert.All(names, name => Assert.Null(GraphJson.GetBoolean(document.RootElement, name)));
    }
}

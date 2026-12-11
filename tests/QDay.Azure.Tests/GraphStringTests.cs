// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Text.Json;

using Microsoft.Extensions.Logging;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>Section 17.4: a string in a Resource Graph row that is too long or holds a control character is read as not there.</summary>
public class GraphStringTests
{
    private const string VaultId = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-qday-main/providers/Microsoft.KeyVault/vaults/kv-qday-main";

    public static TheoryData<string> BadStrings() => new()
    {
        "forged\nline",
        "carriage\rreturn",
        "escape\u001b[31msequence",
        "tab\there",
        "nul\0byte",
        "delete\u007fcharacter",
        "next\u0085line",
        new string('x', 2049),
        new string('x', 5000),
    };

    private static JsonElement Row(string name, string value) =>
        FixtureJson.Parse("{\"" + name + "\":" + JsonSerializer.Serialize(value) + "}");

    [Theory]
    [MemberData(nameof(BadStrings))]
    public void A_string_that_is_too_long_or_holds_a_control_character_is_null(string text)
    {
        Assert.Null(GraphJson.GetString(Row("name", text), "name"));
    }

    [Fact]
    public void A_string_of_exactly_2048_characters_is_kept_and_so_are_ordinary_strings()
    {
        var longest = new string('x', 2048);

        Assert.Equal(longest, GraphJson.GetString(Row("name", longest), "name"));
        Assert.Equal("West US 2", GraphJson.GetString(Row("name", "West US 2"), "name"));
        Assert.Equal("café 中文", GraphJson.GetString(Row("name", "café 中文"), "name"));
        Assert.Null(GraphJson.GetString(Row("name", string.Empty), "name"));
    }

    [Theory]
    [MemberData(nameof(BadStrings))]
    public void A_vault_row_with_a_bad_name_or_location_loses_that_field_and_nothing_of_the_text_stays(string text)
    {
        var row = FixtureJson.Parse(
            "{\"id\":\"" + VaultId + "\",\"name\":" + JsonSerializer.Serialize(text) + ",\"location\":" + JsonSerializer.Serialize(text)
            + ",\"resourceGroup\":" + JsonSerializer.Serialize(text) + ",\"tenantId\":" + JsonSerializer.Serialize(text)
            + ",\"subscriptionId\":\"11111111-1111-1111-1111-111111111111\",\"vaultUri\":\"https://kv-qday-main.vault.azure.net/\"}");

        Assert.True(VaultRecord.TryRead(row, ResolvedEnvironment.Public, out var record));

        Assert.Null(record.Location);
        Assert.Null(record.ResourceGroup);
        Assert.Null(record.TenantId);
        Assert.Equal("kv-qday-main", record.Name);
        Assert.Equal(new Uri("https://kv-qday-main.vault.azure.net/"), record.VaultUri);
    }

    [Theory]
    [MemberData(nameof(BadStrings))]
    public void A_vault_row_with_a_bad_id_is_dropped(string text)
    {
        var row = FixtureJson.Parse("{\"id\":" + JsonSerializer.Serialize(text) + ",\"name\":\"kv-a\",\"subscriptionId\":\"11111111-1111-1111-1111-111111111111\"}");

        Assert.False(VaultRecord.TryRead(row, ResolvedEnvironment.Public, out _));
    }

    [Theory]
    [MemberData(nameof(BadStrings))]
    public void A_subscription_row_with_a_bad_name_or_tenant_or_state_loses_that_field(string text)
    {
        var row = FixtureJson.Parse(
            "{\"subscriptionId\":\"11111111-1111-1111-1111-111111111111\",\"name\":" + JsonSerializer.Serialize(text) + ",\"tenantId\":" + JsonSerializer.Serialize(text)
            + ",\"state\":" + JsonSerializer.Serialize(text) + "}");

        Assert.True(SubscriptionRecord.TryRead(row, out var record));

        Assert.Null(record.DisplayName);
        Assert.Null(record.TenantId);
        Assert.Null(record.State);
    }

    [Theory]
    [MemberData(nameof(BadStrings))]
    public void A_subscription_row_with_a_bad_subscription_ID_is_dropped(string text)
    {
        var row = FixtureJson.Parse("{\"subscriptionId\":" + JsonSerializer.Serialize(text) + ",\"name\":\"x\"}");

        Assert.False(SubscriptionRecord.TryRead(row, out _));
    }

    [Fact]
    public async Task Nothing_of_a_bad_row_text_reaches_a_vault_the_scanner_lists_and_the_bad_id_row_is_dropped_and_counted()
    {
        using var harness = new AzureTestHarness();
        const string Forged = "kv-forged\n[ERROR] fake line";
        const string Escape = "west\u001b[2Jus";
        var tooLong = new string('l', 3000);
        string[] rows =
        [
            "{\"id\":\"" + VaultId + "\",\"name\":" + JsonSerializer.Serialize(Forged) + ",\"location\":" + JsonSerializer.Serialize(Escape) + ",\"resourceGroup\":" + JsonSerializer.Serialize(tooLong)
                + ",\"subscriptionId\":\"11111111-1111-1111-1111-111111111111\",\"tenantId\":\"22222222-2222-2222-2222-222222222222\",\"vaultUri\":\"https://kv-qday-main.vault.azure.net/\",\"publicNetworkAccess\":" + JsonSerializer.Serialize(Escape) + "}",
            "{\"id\":" + JsonSerializer.Serialize("/subscriptions/x/vaults/kv-evil\n[ERROR]") + ",\"name\":\"kv-evil\",\"subscriptionId\":\"11111111-1111-1111-1111-111111111111\"}",
        ];
        harness.Handler.Override(
            request => request.Method == "POST" && request.Url.AbsolutePath == "/providers/Microsoft.ResourceGraph/resources",
            _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{\"totalRecords\":2,\"count\":2,\"data\":[" + string.Join(",", rows) + "],\"resultTruncated\":\"false\"}"));
        var logs = new ListLoggerFactory();
        var scanner = harness.CreateScanner(loggerFactory: logs);

        var vaults = await scanner.GetKeyVaultsAsync(CertificateFixtures.SubscriptionId, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken);

        var vault = Assert.Single(vaults);
        Assert.Equal("kv-qday-main", vault.Name);
        Assert.Null(vault.Location);
        Assert.Null(vault.ResourceGroup);
        Assert.Null(vault.PublicNetworkAccess);
        Assert.Equal(VaultId, vault.ResourceId);
        var everything = string.Join(" | ", new[] { vault.Name, vault.Location, vault.ResourceGroup, vault.PublicNetworkAccess, vault.NetworkDefaultAction, vault.TenantId, vault.ResourceId, vault.SubscriptionId }.Where(text => text is not null));
        Assert.DoesNotContain(everything, char.IsControl);
        Assert.DoesNotContain("ERROR", everything, StringComparison.Ordinal);
        var warning = Assert.Single(logs.Entries, entry => entry.Level == LogLevel.Warning);
        Assert.Equal("Resource Graph returned 1 row(s) that could not be used and were dropped.", warning.Message);
    }
}

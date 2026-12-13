// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Text.Json;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

public class ApplicationGatewayRecordTests
{
    private const string Subscription = "00000000-0000-0000-0000-00000000000a";
    private const string GatewayId = "/subscriptions/" + Subscription + "/resourceGroups/example-group/providers/Microsoft.Network/applicationGateways/gw-example";

    private static ApplicationGatewayRecord? Read(string json)
    {
        using var document = JsonDocument.Parse(json);
        return ApplicationGatewayRecord.TryRead(document.RootElement, out var record) ? record : null;
    }

    [Fact]
    public void A_complete_row_is_read_into_every_field()
    {
        var record = Read(
            $$$"""
            {"id":"{{{GatewayId}}}","location":"westus","subscriptionId":"00000000-0000-0000-0000-00000000000A","tenantId":"00000000-0000-0000-0000-000000000002",
             "sslCertificates":[
               {"name":"uploaded","id":"{{{GatewayId}}}/sslCertificates/uploaded","properties":{"provisioningState":"Succeeded","httpListeners":[{"id":"x"}],"publicCertData":"QUJD"}},
               {"name":"from-vault","properties":{"keyVaultSecretId":"https://example-vault.vault.azure.net/secrets/example"}}]}
            """);

        Assert.NotNull(record);
        Assert.Equal((GatewayId, "gw-example", "westus", Subscription, "00000000-0000-0000-0000-000000000002"), (record.Id, record.Name, record.Location, record.SubscriptionId, record.TenantId));
        Assert.Equal(
            [
                new ApplicationGatewayCertificateRecord { Name = "uploaded", PublicCertData = "QUJD", HasKeyVaultSecret = false },
                new ApplicationGatewayCertificateRecord { Index = 1, Name = "from-vault", PublicCertData = null, HasKeyVaultSecret = true, KeyVaultSecretId = "https://example-vault.vault.azure.net/secrets/example" },
            ],
            record.Certificates);
    }

    [Fact]
    public void A_gateway_without_certificates_is_read_with_an_empty_list()
    {
        var record = Read($$$"""{"id":"{{{GatewayId}}}","subscriptionId":"{{{Subscription}}}"}""");

        Assert.NotNull(record);
        Assert.Empty(record.Certificates);
    }

    [Theory]
    [InlineData("""{"subscriptionId":"00000000-0000-0000-0000-00000000000a"}""")]
    [InlineData("""{"id":"/subscriptions/00000000-0000-0000-0000-00000000000a/resourceGroups/g/providers/Microsoft.Network/applicationGateways/gw","subscriptionId":"not-a-guid"}""")]
    [InlineData("""{"id":"/subscriptions/00000000-0000-0000-0000-00000000000b/resourceGroups/g/providers/Microsoft.Network/applicationGateways/gw","subscriptionId":"00000000-0000-0000-0000-00000000000a"}""")]
    [InlineData("""{"id":"/subscriptions/00000000-0000-0000-0000-00000000000a/resourceGroups/g/providers/Microsoft.Network/loadBalancers/gw","subscriptionId":"00000000-0000-0000-0000-00000000000a"}""")]
    [InlineData("""{"id":"/subscriptions/00000000-0000-0000-0000-00000000000a/resourceGroups/g/providers/Microsoft.Network/applicationGateways/gw/sslCertificates/c","subscriptionId":"00000000-0000-0000-0000-00000000000a"}""")]
    [InlineData("""{"id":"/subscriptions/00000000-0000-0000-0000-00000000000a/resourceGroups/g/providers/Microsoft.Network/applicationGateways/","subscriptionId":"00000000-0000-0000-0000-00000000000a"}""")]
    [InlineData("""{"id":"/subscriptions/00000000-0000-0000-0000-00000000000a/resourceGroups/g/providers/Microsoft.Network/applicationGateways/gw with space","subscriptionId":"00000000-0000-0000-0000-00000000000a"}""")]
    [InlineData("""{"id":"/subscriptions/00000000-0000-0000-0000-00000000000a/resourceGroups/g?x=1/providers/Microsoft.Network/applicationGateways/gw","subscriptionId":"00000000-0000-0000-0000-00000000000a"}""")]
    [InlineData("""{"id":"/subscriptions/00000000-0000-0000-0000-00000000000a/resourceGroups/g\u001b[31m/providers/Microsoft.Network/applicationGateways/gw","subscriptionId":"00000000-0000-0000-0000-00000000000a"}""")]
    public void A_row_that_does_not_have_the_id_of_a_gateway_of_its_subscription_is_dropped(string json)
    {
        Assert.Null(Read(json));
    }

    [Fact]
    public void The_type_of_the_id_is_compared_without_regard_to_casing()
    {
        var record = Read($$$"""{"id":"/subscriptions/{{{Subscription}}}/resourcegroups/example-group/providers/microsoft.network/applicationgateways/gw-example","subscriptionId":"{{{Subscription}}}"}""");

        Assert.NotNull(record);
        Assert.Equal("gw-example", record.Name);
    }

    [Fact]
    public void A_certificate_name_that_is_not_valid_is_read_as_no_name_and_the_entry_is_kept()
    {
        var record = Read(
            $$$"""
            {"id":"{{{GatewayId}}}","subscriptionId":"{{{Subscription}}}","sslCertificates":[
              {"name":"has space","properties":{"publicCertData":"QUJD"}},
              {"name":"../escape","properties":{"publicCertData":"QUJD"}},
              {"name":"","properties":{"publicCertData":"QUJD"}},
              {"properties":{"publicCertData":"QUJD"}},
              {"name":"ok_name-1.0","properties":{"publicCertData":"QUJD"}}]}
            """);

        Assert.NotNull(record);
        Assert.Equal([null, null, null, null, "ok_name-1.0"], record.Certificates.Select(certificate => certificate.Name));
        Assert.Equal([0, 1, 2, 3, 4], record.Certificates.Select(certificate => certificate.Index));
    }

    [Fact]
    public void A_certificate_name_of_more_than_eighty_characters_is_read_as_no_name()
    {
        Assert.False(ApplicationGatewayRecord.IsValidCertificateName(new string('a', 81)));
        Assert.True(ApplicationGatewayRecord.IsValidCertificateName(new string('a', 80)));
    }

    [Fact]
    public void Certificate_data_is_kept_whole_although_it_is_longer_than_the_text_rule_of_other_fields()
    {
        var data = new string('A', 5000);

        var record = Read($$$"""{"id":"{{{GatewayId}}}","subscriptionId":"{{{Subscription}}}","sslCertificates":[{"name":"long","properties":{"publicCertData":"{{{data}}}"}}]}""");

        Assert.NotNull(record);
        Assert.Equal(data, Assert.Single(record.Certificates).PublicCertData);
    }

    [Fact]
    public void Entries_and_properties_of_the_wrong_type_are_read_as_not_there()
    {
        var record = Read(
            $$$"""
            {"id":"{{{GatewayId}}}","subscriptionId":"{{{Subscription}}}","sslCertificates":[
              null, 5, "text", [],
              {"name":"a","properties":"not-an-object"},
              {"name":"b","properties":{"publicCertData":5,"keyVaultSecretId":""}},
              {"name":"c","properties":{"publicCertData":""}}]}
            """);

        Assert.NotNull(record);
        Assert.Equal(["a", "b", "c"], record.Certificates.Select(certificate => certificate.Name));
        Assert.Equal([4, 5, 6], record.Certificates.Select(certificate => certificate.Index));
        Assert.All(record.Certificates, certificate =>
        {
            Assert.Null(certificate.PublicCertData);
            Assert.False(certificate.HasKeyVaultSecret);
            Assert.Null(certificate.KeyVaultSecretId);
        });
    }

    [Fact]
    public void A_list_of_certificates_that_is_not_an_array_is_read_as_empty()
    {
        var record = Read($$$"""{"id":"{{{GatewayId}}}","subscriptionId":"{{{Subscription}}}","sslCertificates":{"name":"a"}}""");

        Assert.NotNull(record);
        Assert.Empty(record.Certificates);
    }

    [Fact]
    public void The_query_asks_for_application_gateways_only_and_for_nothing_that_is_secret()
    {
        var query = ResourceGraphQueries.ApplicationGateways;

        Assert.StartsWith("resources | where type =~ 'microsoft.network/applicationgateways' | project ", query, StringComparison.Ordinal);
        Assert.Contains("sslCertificates = properties.sslCertificates", query, StringComparison.Ordinal);
        Assert.Contains("skuTier = tostring(properties.sku.tier)", query, StringComparison.Ordinal);
        Assert.Contains("sslPolicy = properties.sslPolicy", query, StringComparison.Ordinal);
        Assert.Contains("sslProfiles = properties.sslProfiles", query, StringComparison.Ordinal);
        Assert.Contains("httpListeners = properties.httpListeners", query, StringComparison.Ordinal);
        Assert.DoesNotContain("password", query, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("properties.sslCertificates.", query, StringComparison.Ordinal);
    }
}

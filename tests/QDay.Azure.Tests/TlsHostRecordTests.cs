// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Text.Json;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

public class TlsHostRecordTests
{
    private const string Subscription = "00000000-0000-0000-0000-00000000000a";
    private const string SiteId = "/subscriptions/" + Subscription + "/resourceGroups/example-group/providers/Microsoft.Web/sites/example-site";
    private const string EndpointId = "/subscriptions/" + Subscription + "/resourceGroups/example-group/providers/Microsoft.Cdn/profiles/example-profile/afdEndpoints/example-endpoint";

    private static TlsHostRecord? Read(string json)
    {
        using var document = JsonDocument.Parse(json);
        return TlsHostRecord.TryRead(document.RootElement, out var record) ? record : null;
    }

    [Theory]
    [InlineData("app.example.net", true)]
    [InlineData("APP.Example.NET", true)]
    [InlineData("xn--bcher-kva.example", true)]
    [InlineData("*.example.net", false)]
    [InlineData("example-site.scm.azurewebsites.net", false)]
    [InlineData("scm.example.net", true)]
    [InlineData("example-site.scm.example.net", true)]
    [InlineData("www.scm.contoso.net", true)]
    [InlineData("example-site.scm.example-ase.appserviceenvironment.net", false)]
    [InlineData("EXAMPLE-SITE.SCM.Example-Ase.AppServiceEnvironment.net", false)]
    [InlineData("example-site.example-ase.appserviceenvironment.net", true)]
    [InlineData("0x7f.0x1", false)]
    [InlineData("0177.0.0.1", false)]
    [InlineData("0xa.0.0.1", false)]
    [InlineData("1.2.3.example", true)]
    [InlineData("example.1net", false)]
    [InlineData("localhost", false)]
    [InlineData("printer.local", false)]
    [InlineData("10.0.0.4", false)]
    [InlineData("[::1]", false)]
    [InlineData("example.net.", false)]
    [InlineData("-a.example.net", false)]
    [InlineData("a_b.example.net", false)]
    [InlineData("a..example.net", false)]
    [InlineData("exa mple.net", false)]
    [InlineData("bücher.example", false)]
    [InlineData("", false)]
    public void Only_a_plain_dns_name_is_a_host_that_a_probe_may_connect_to(string name, bool allowed)
    {
        Assert.Equal(allowed, TlsHostNames.TryNormalize(name, out var host));
        Assert.Equal(allowed ? name.ToLowerInvariant() : string.Empty, host);
    }

    [Fact]
    public void A_name_longer_than_253_characters_or_with_a_label_longer_than_63_is_not_a_host()
    {
        Assert.False(TlsHostNames.TryNormalize(string.Join('.', new string('a', 64), "example"), out _));
        Assert.False(TlsHostNames.TryNormalize(string.Join('.', new string('a', 63), new string('b', 63), new string('c', 63), new string('d', 62)), out _));
    }

    [Fact]
    public void A_site_gives_its_enabled_and_its_host_names_once_each_without_the_kudu_site_and_wildcards()
    {
        var record = Read(
            $$"""
            {"id":"{{SiteId}}","type":"microsoft.web/sites","location":"westus","subscriptionId":"{{Subscription}}","tenantId":"00000000-0000-0000-0000-000000000002",
             "enabledHostNames":["example-site.azurewebsites.net","example-site.scm.azurewebsites.net","www.example.net"],
             "hostNames":["Example-Site.azurewebsites.net","*.example.net","api.example.net",7,null,"bad name"]}
            """);

        Assert.NotNull(record);
        Assert.Equal(["example-site.azurewebsites.net", "www.example.net", "api.example.net"], record.Hosts);
        Assert.Equal(3, record.Dropped);
        Assert.Equal((SiteId, "westus", Subscription), (record.Id, record.Location, record.SubscriptionId));
    }

    [Fact]
    public void A_front_door_endpoint_gives_its_host_name()
    {
        var record = Read($$"""{"id":"{{EndpointId}}","type":"microsoft.cdn/profiles/afdendpoints","subscriptionId":"{{Subscription}}","hostName":"example-endpoint-abc.z01.azurefd.net"}""");

        Assert.NotNull(record);
        Assert.Equal(["example-endpoint-abc.z01.azurefd.net"], record.Hosts);
    }

    [Theory]
    [InlineData("""{"id":"/subscriptions/00000000-0000-0000-0000-00000000000a/resourceGroups/g/providers/Microsoft.Cdn/profiles/p/afdEndpoints/e","type":"microsoft.cdn/profiles/afdendpoints","subscriptionId":"00000000-0000-0000-0000-00000000000a"}""")]
    [InlineData("""{"id":"/subscriptions/00000000-0000-0000-0000-00000000000a/resourceGroups/g/providers/Microsoft.Cdn/profiles/p/afdEndpoints/e","type":"microsoft.cdn/profiles/afdendpoints","subscriptionId":"00000000-0000-0000-0000-00000000000a","hostName":""}""")]
    [InlineData("""{"id":"/subscriptions/00000000-0000-0000-0000-00000000000a/resourceGroups/g/providers/Microsoft.Cdn/profiles/p/afdEndpoints/e","type":"microsoft.cdn/profiles/afdendpoints","subscriptionId":"00000000-0000-0000-0000-00000000000a","hostName":null}""")]
    public void A_front_door_endpoint_without_a_host_name_is_read_with_no_hosts_and_nothing_dropped(string json)
    {
        var record = Read(json);

        Assert.NotNull(record);
        Assert.Empty(record.Hosts);
        Assert.Equal(0, record.Dropped);
    }

    [Fact]
    public void A_site_without_a_host_name_is_read_with_no_hosts()
    {
        var record = Read($$"""{"id":"{{SiteId}}","type":"microsoft.web/sites","subscriptionId":"{{Subscription}}"}""");

        Assert.NotNull(record);
        Assert.Empty(record.Hosts);
    }

    [Theory]
    [InlineData("""{"id":"/subscriptions/00000000-0000-0000-0000-00000000000a/resourceGroups/g/providers/Microsoft.Web/sites/s","type":"microsoft.network/applicationgateways","subscriptionId":"00000000-0000-0000-0000-00000000000a"}""")]
    [InlineData("""{"id":"/subscriptions/00000000-0000-0000-0000-00000000000b/resourceGroups/g/providers/Microsoft.Web/sites/s","type":"microsoft.web/sites","subscriptionId":"00000000-0000-0000-0000-00000000000a"}""")]
    [InlineData("""{"id":"/subscriptions/00000000-0000-0000-0000-00000000000a/resourceGroups/g/providers/Microsoft.Web/sites/s?x","type":"microsoft.web/sites","subscriptionId":"00000000-0000-0000-0000-00000000000a"}""")]
    [InlineData("""{"id":"/nothing","type":"microsoft.web/sites","subscriptionId":"00000000-0000-0000-0000-00000000000a"}""")]
    [InlineData("""{"type":"microsoft.web/sites","subscriptionId":"00000000-0000-0000-0000-00000000000a"}""")]
    public void A_row_that_is_not_a_site_or_an_endpoint_of_its_subscription_is_dropped(string json)
    {
        Assert.Null(Read(json));
    }

    [Fact]
    public void A_resource_gives_at_most_100_hosts_and_counts_the_rest()
    {
        var names = string.Join(",", Enumerable.Range(0, 130).Select(i => $"\"h{i}.example.net\""));

        var record = Read($$"""{"id":"{{SiteId}}","type":"microsoft.web/sites","subscriptionId":"{{Subscription}}","hostNames":[{{names}}]}""");

        Assert.NotNull(record);
        Assert.Equal(TlsHostRecord.MaxHostsPerResource, record.Hosts.Count);
        Assert.Equal("h0.example.net", record.Hosts[0]);
        Assert.Equal(30, record.Dropped);
    }
}

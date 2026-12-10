// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net;

using Microsoft.AspNetCore.Mvc.Testing;

namespace QDay.MockAzure.Tests;

public class RootEndpointTests
{
    [Fact]
    public async Task Get_root_returns_service_name()
    {
        await using var factory = new WebApplicationFactory<Program>();
        using var client = factory.CreateClient();

        using var response = await client.GetAsync("/", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("QDay.MockAzure", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;

namespace QDay.ScanJob.Tests;

public class ScanJobRunnerTests
{
    [Fact]
    public void A_connection_string_that_is_not_valid_is_refused_without_repeating_any_of_it()
    {
        // The Azure SDK names a duplicate setting in its message, and here that name is the secret.
        var builder = Host.CreateEmptyApplicationBuilder(null);
        builder.Configuration.AddInMemoryCollection([new("ConnectionStrings:blobs", "secret-key-value=1;secret-key-value=2")]);
        builder.AddAzureBlobServiceClient(ScanJobOptions.StorageConnectionName);
        using var host = builder.Build();

        var ex = Assert.Throws<InvalidOperationException>(() => ScanJobRunner.GetBlobServiceClient(host.Services));

        Assert.DoesNotContain("secret-key-value", ex.Message, StringComparison.Ordinal);
    }
}

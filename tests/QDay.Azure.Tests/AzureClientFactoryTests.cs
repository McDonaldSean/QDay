// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

public class AzureClientFactoryTests
{
    [Fact]
    public void The_constructor_rejects_null_settings()
    {
        Assert.Throws<ArgumentNullException>(() => new AzureClientFactory(null!));
    }
}

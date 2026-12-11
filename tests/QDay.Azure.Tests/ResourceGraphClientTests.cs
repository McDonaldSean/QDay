// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

public class ResourceGraphClientTests
{
    // GAP: the limit is the 1,000 pages that the documentation of the scanner names.
    [Fact]
    public void The_most_pages_that_one_query_reads_is_one_thousand()
    {
        Assert.Equal(1000, ResourceGraphClient.MaxPages);
    }
}

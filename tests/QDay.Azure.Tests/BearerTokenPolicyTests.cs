// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>
/// Section 19.5: the token cache hands out a token only while it has more than ten minutes left, because the SDK's own bearer-token policy asks for a new token
/// before that. This shows where the SDK's line is, against the installed Azure.Core (1.64.0: five minutes), so that a later version that moves it above the cache's limit
/// fails here and not in the field. The expiry of the tokens is counted from the real clock, because the policy reads the real clock; the margins are minutes.
/// </summary>
public class BearerTokenPolicyTests
{
    [Fact]
    public void The_limit_of_the_cache_is_longer_than_the_time_before_expiry_at_which_the_SDK_asks_again()
    {
        // The two tests above pin the SDK's line between 270 and 330 seconds.
        Assert.True(CachingCredential.MinimumRemainingLifetime > TimeSpan.FromSeconds(330));
    }
}

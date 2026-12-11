// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Core;
using Azure.Core.Pipeline;
using Azure.ResourceManager;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>
/// Section 19.5: the token cache hands out a token only while it has more than ten minutes left, because the SDK's own bearer-token policy asks for a new token
/// before that. This shows where the SDK's line is, against the installed Azure.Core (1.64.0: five minutes), so that a later version that moves it above the cache's limit
/// fails here and not in the field. The expiry of the tokens is counted from the real clock, because the policy reads the real clock; the margins are minutes.
/// </summary>
public class BearerTokenPolicyTests
{
    private sealed class ExpiringCredential : TokenCredential
    {
        private readonly TimeSpan _lifetime;
        private readonly TaskCompletionSource _second = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _calls;

        public ExpiringCredential(TimeSpan lifetime)
        {
            _lifetime = lifetime;
        }

        public int Calls => Volatile.Read(ref _calls);

        public Task SecondCall => _second.Task;

        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) => Issue();

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) => new(Issue());

        private AccessToken Issue()
        {
            if (Interlocked.Increment(ref _calls) == 2)
            {
                _second.TrySetResult();
            }

            return new AccessToken("fake-token-for-tests", TimeProvider.System.GetUtcNow() + _lifetime);
        }
    }

    private static async Task ListSubscriptionsAsync(ArmClient client)
    {
        await foreach (var subscription in client.GetSubscriptions().GetAllAsync(TestContext.Current.CancellationToken))
        {
            Assert.NotNull(subscription);
        }
    }

    // Two requests through one client of the SDK, which has one pipeline and so one token cache of the SDK's own, with the replay handler as its transport.
    private static async Task<ExpiringCredential> TwoRequestsAsync(TimeSpan lifetime)
    {
        using var harness = new AzureTestHarness();
        var credential = new ExpiringCredential(lifetime);
        var client = new ArmClient(credential, null, new ArmClientOptions { Transport = new HttpClientTransport(harness.HttpClient), Retry = { MaxRetries = 0 } });

        await ListSubscriptionsAsync(client);
        await ListSubscriptionsAsync(client);

        harness.AssertNoUnmatched();
        return credential;
    }

    [Fact]
    public async Task The_SDK_asks_for_a_new_token_when_the_one_it_has_expires_in_less_than_five_minutes()
    {
        var credential = await TwoRequestsAsync(TimeSpan.FromSeconds(270));

        // The refresh may run in the background: wait for it, with a net that turns a hang into a failure.
        await credential.SecondCall.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

        Assert.True(credential.Calls >= 2);
    }

    [Fact]
    public async Task The_SDK_keeps_a_token_that_expires_in_more_than_five_minutes()
    {
        var credential = await TwoRequestsAsync(TimeSpan.FromSeconds(330));

        Assert.Equal(1, credential.Calls);
    }

    [Fact]
    public void The_limit_of_the_cache_is_longer_than_the_time_before_expiry_at_which_the_SDK_asks_again()
    {
        // The two tests above pin the SDK's line between 270 and 330 seconds.
        Assert.True(CachingCredential.MinimumRemainingLifetime > TimeSpan.FromSeconds(330));
    }
}

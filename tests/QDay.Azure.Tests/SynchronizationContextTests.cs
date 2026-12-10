// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>
/// Section 17.2: a caller that blocks on the scanner from a <see cref="SynchronizationContext"/> that runs one piece of work at a time (here, one that never
/// runs anything) must not deadlock, because nothing of the scanner captures that context.
/// </summary>
public class SynchronizationContextTests
{
    private const int TimeoutMilliseconds = 30_000;

    // Runs the body on a thread of its own whose SynchronizationContext counts what is posted to it and never runs it. The body is called on that thread, so
    // whatever it starts runs first on the thread, with the context current, and a continuation that captured the context is posted and never runs.
    private static T RunOnBlockedContext<T>(Func<Task<T>> body, out int posts)
    {
        var context = new NeverRunsContext();
        T? result = default;
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            SynchronizationContext.SetSynchronizationContext(context);
            try
            {
                var task = body();
                if (!task.Wait(TimeSpan.FromSeconds(20)))
                {
                    failure = new TimeoutException("The call did not complete: a continuation was posted to the blocked context.");
                    return;
                }

                result = task.Result;
            }
            catch (Exception exception)
            {
                failure = exception;
            }
        });

        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(25)), "The thread did not finish.");
        posts = context.PostCount;

        if (failure is not null)
        {
            Assert.Fail($"{failure.GetType().Name}: {failure.Message} (posts to the context: {posts})");
        }

        return result!;
    }

    [Fact(Timeout = TimeoutMilliseconds)]
    public void The_tenant_cache_completes_for_a_caller_on_a_blocked_context()
    {
        using var harness = new AzureTestHarness();
        var token = TestContext.Current.CancellationToken;
        var cache = new TenantCache(harness.CreateClients().ArmClient);

        var tenant = RunOnBlockedContext(() => cache.GetAsync(token), out var posts);

        Assert.NotNull(tenant);
        Assert.Equal(0, posts);
    }

    [Fact(Timeout = TimeoutMilliseconds)]
    public void A_whole_listing_of_the_vaults_completes_for_a_caller_on_a_blocked_context()
    {
        using var harness = new AzureTestHarness();
        var token = TestContext.Current.CancellationToken;
        var scanner = harness.CreateScanner();

        var vaults = RunOnBlockedContext(
            async () =>
            {
                var list = new List<AzureKeyVault>();
                await foreach (var vault in scanner.GetKeyVaultsAsync(CertificateFixtures.SubscriptionId, token).ConfigureAwait(false))
                {
                    list.Add(vault);
                }

                return list;
            },
            out var posts);

        Assert.Equal(5, vaults.Count);
        Assert.Equal(0, posts);
        harness.AssertNoUnmatched();
    }

    [Fact(Timeout = TimeoutMilliseconds)]
    public void Reading_the_certificates_of_a_vault_completes_for_a_caller_on_a_blocked_context()
    {
        using var harness = new AzureTestHarness();
        var token = TestContext.Current.CancellationToken;
        var scanner = harness.CreateScanner();

        var scan = RunOnBlockedContext(() => scanner.GetVulnerableCertificatesAsync(CertificateFixtures.MainVaultUri, cancellationToken: token), out var posts);

        Assert.True(scan.IsComplete);
        Assert.Equal(12, scan.Certificates.Count);
        Assert.Equal(0, posts);
        harness.AssertNoUnmatched();
    }

    private sealed class NeverRunsContext : SynchronizationContext
    {
        private int _posts;

        public int PostCount => Volatile.Read(ref _posts);

        public override void Post(SendOrPostCallback d, object? state) => Interlocked.Increment(ref _posts);

        public override void Send(SendOrPostCallback d, object? state) => Interlocked.Increment(ref _posts);
    }
}

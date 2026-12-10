// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Scanning;

namespace QDay.Core.Tests;

[Collection(ScanEngineSerial.Name)]
public class ScanRunStateTests
{
    private const int Calls = 2000;

    [Fact]
    public async Task The_provider_and_every_analyzer_context_in_one_run_see_the_same_instance()
    {
        var seen = new List<ScanRunState>();
        var gate = new Lock();

        void Record(ScanRunState state)
        {
            lock (gate)
            {
                seen.Add(state);
            }
        }

        var provider = new FakeProvider(
            "p",
            [
                Fakes.Analyzer("a1", "vault", (c, _) =>
                {
                    Record(c.RunState);
                    return Task.CompletedTask;
                }),
                Fakes.Analyzer("a2", "vault", (c, _) =>
                {
                    Record(c.RunState);
                    return Task.CompletedTask;
                }),
            ],
            (context, ct) =>
            {
                Record(context.RunState);
                return FakeProvider.ToAsync([Fakes.Scope("p", "vault", "v1"), Fakes.Scope("p", "vault", "v2")], ct);
            });

        await Fakes.Run(provider);

        Assert.Equal(1 + 4, seen.Count);
        Assert.All(seen, s => Assert.Same(seen[0], s));
    }

    [Fact]
    public async Task Providers_of_one_run_share_the_instance()
    {
        var states = new List<ScanRunState>();
        ScanProvider Make(string name) => new FakeProvider(
            name,
            [],
            (context, ct) =>
            {
                lock (states)
                {
                    states.Add(context.RunState);
                }

                return FakeProvider.ToAsync([], ct);
            });

        await Fakes.Run(Make("p1"), Make("p2"));

        Assert.Equal(2, states.Count);
        Assert.Same(states[0], states[1]);
    }

    [Fact]
    public async Task Two_runs_of_the_same_engine_see_different_instances()
    {
        var states = new List<ScanRunState>();
        var provider = new FakeProvider(
            "p",
            [Fakes.Analyzer("a", "vault", (c, _) =>
            {
                lock (states)
                {
                    states.Add(c.RunState);
                }

                return Task.CompletedTask;
            })],
            [Fakes.Scope("p", "vault", "v1")]);
        var engine = new ScanEngine([provider]);

        await engine.RunAsync(cancellationToken: TestContext.Current.CancellationToken);
        await engine.RunAsync(cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(2, states.Count);
        Assert.NotSame(states[0], states[1]);
    }

    [Fact]
    public void Contexts_made_without_a_run_state_each_get_a_new_empty_one()
    {
        var scope = Fakes.Scope("p", "vault", "v1");
        var shared = new ScanRunState();

        Assert.NotNull(new ScopeResolutionContext().RunState);
        Assert.NotSame(new ScopeResolutionContext().RunState, new ScopeResolutionContext().RunState);
        Assert.NotSame(new AnalyzerContext(scope).RunState, new AnalyzerContext(scope).RunState);
        Assert.Same(shared, new ScopeResolutionContext(null, shared).RunState);
        Assert.Same(shared, new AnalyzerContext(scope, null, shared).RunState);
    }

    [Fact]
    public void GetOrAdd_returns_the_stored_value_for_the_same_key()
    {
        var state = new ScanRunState();
        var key = new object();

        var first = state.GetOrAdd(key, () => new List<int>());
        var second = state.GetOrAdd(key, () => new List<int>());

        Assert.Same(first, second);
    }

    [Fact]
    public void The_factory_runs_once_under_concurrent_callers_for_one_key()
    {
        var state = new ScanRunState();
        var key = new object();
        var factoryCalls = 0;
        var results = new object[Calls];

        Parallel.For(0, Calls, i =>
        {
            results[i] = state.GetOrAdd(key, () =>
            {
                Interlocked.Increment(ref factoryCalls);
                Thread.Sleep(1);
                return new object();
            });
        });

        Assert.Equal(1, factoryCalls);
        Assert.All(results, r => Assert.Same(results[0], r));
    }

    [Fact]
    public void Equal_but_not_identical_keys_get_separate_values()
    {
        var state = new ScanRunState();
        var keyA = new string(['k', 'e', 'y']);
        var keyB = new string(['k', 'e', 'y']);
        Assert.Equal(keyA, keyB);
        Assert.NotSame(keyA, keyB);

        var a = state.GetOrAdd(keyA, () => new List<int>());
        var b = state.GetOrAdd(keyB, () => new List<int>());

        Assert.NotSame(a, b);
        Assert.Same(a, state.GetOrAdd(keyA, () => new List<int>()));
        Assert.Same(b, state.GetOrAdd(keyB, () => new List<int>()));
    }

    [Fact]
    public void A_value_of_another_type_throws_invalid_operation()
    {
        var state = new ScanRunState();
        var key = new object();
        state.GetOrAdd(key, () => "text");

        Assert.Throws<InvalidOperationException>(() => state.GetOrAdd(key, () => new List<int>()));
        Assert.Equal("text", state.GetOrAdd<object>(key, () => new object()));
    }

    [Fact]
    public void Null_arguments_throw()
    {
        var state = new ScanRunState();

        Assert.Throws<ArgumentNullException>(() => state.GetOrAdd<object>(null!, () => new object()));
        Assert.Throws<ArgumentNullException>(() => state.GetOrAdd<object>(new object(), null!));
    }
}

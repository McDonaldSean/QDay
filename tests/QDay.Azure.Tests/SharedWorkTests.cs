// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>
/// The work that several callers share (the tenant lookup, the query of a batch): it runs on the thread pool with a token of its own, the callers are counted, and the work
/// is cancelled only when the last caller has left. The gates are tasks; the thirty seconds are only a net that turns a hang into a failure.
/// </summary>
public class SharedWorkTests
{
    private static readonly TimeSpan Net = TimeSpan.FromSeconds(30);

    [Fact]
    public async Task The_work_runs_on_the_thread_pool_and_not_on_the_context_of_the_caller()
    {
        var context = new CountingContext();
        SharedWork<bool>? work = null;
        var thread = new Thread(() =>
        {
            SynchronizationContext.SetSynchronizationContext(context);
            work = SharedWork<bool>.Start(_ => Task.FromResult(SynchronizationContext.Current is null && Thread.CurrentThread.IsThreadPoolThread));
        });

        thread.Start();
        Assert.True(thread.Join(Net), "The thread did not finish.");

        Assert.True(await work!.Completion.WaitAsync(Net, TestContext.Current.CancellationToken));
        Assert.Equal(0, context.PostCount);
    }

    [Fact]
    public async Task Only_the_last_waiter_that_leaves_while_the_work_is_running_says_that_the_work_is_to_be_cancelled()
    {
        var gate = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        var work = SharedWork<int>.Start(_ => gate.Task);
        work.Join();
        work.Join();
        work.Join();

        Assert.False(work.Leave());
        Assert.False(work.Leave());
        Assert.True(work.Leave());

        gate.SetResult(7);
        Assert.Equal(7, await work.Completion.WaitAsync(Net, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_waiter_that_leaves_after_the_work_has_finished_does_not_cancel_it()
    {
        var work = SharedWork<int>.Start(_ => Task.FromResult(5));
        work.Join();
        Assert.Equal(5, await work.Completion.WaitAsync(Net, TestContext.Current.CancellationToken));

        Assert.False(work.Leave());
    }

    [Fact]
    public async Task Cancel_cancels_the_token_that_the_work_was_given_and_only_then()
    {
        var started = new TaskCompletionSource<CancellationToken>(TaskCreationOptions.RunContinuationsAsynchronously);
        var work = SharedWork<int>.Start(async token =>
        {
            started.SetResult(token);
            await Task.Delay(Timeout.Infinite, token).ConfigureAwait(false);
            return 0;
        });
        var token = await started.Task.WaitAsync(Net, TestContext.Current.CancellationToken);
        Assert.False(token.IsCancellationRequested);

        work.Cancel();

        Assert.True(token.IsCancellationRequested);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => work.Completion.WaitAsync(Net, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Cancel_after_the_work_has_finished_does_nothing()
    {
        var work = SharedWork<int>.Start(_ => Task.FromResult(1));
        await work.Completion.WaitAsync(Net, TestContext.Current.CancellationToken);

        var exception = Record.Exception(work.Cancel);

        Assert.Null(exception);
        Assert.Equal(1, await work.Completion);
    }

    [Fact]
    public async Task A_failure_of_the_work_is_given_to_a_caller_that_waits_for_it()
    {
        var work = SharedWork<int>.Start(_ => throw new NotSupportedException("the work failed"));

        var exception = await Assert.ThrowsAsync<NotSupportedException>(() => work.Completion);

        Assert.Equal("the work failed", exception.Message);
    }

    // GAP: a failure that nobody observes does not become an unobserved task exception: the continuation of Start has observed it.
    [Fact]
    public void A_failure_that_nobody_waits_for_is_not_an_unobserved_task_exception()
    {
        var failure = new NotSupportedException("unobserved-marker-" + Guid.NewGuid().ToString("N"));
        var seen = 0;
        void Handler(object? sender, UnobservedTaskExceptionEventArgs args)
        {
            if (args.Exception.Flatten().InnerExceptions.Contains(failure))
            {
                Interlocked.Increment(ref seen);
            }
        }

        TaskScheduler.UnobservedTaskException += Handler;
        try
        {
            var done = StartAndDrop(failure);
            Assert.True(done.WaitOne(Net), "The work did not end.");
            for (var i = 0; i < 3; i++)
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
            }

            Assert.Equal(0, Volatile.Read(ref seen));
        }
        finally
        {
            TaskScheduler.UnobservedTaskException -= Handler;
        }
    }

    // Starts failing work, keeps nothing of it but the handle that says that it has ended (the wait handle does not observe the exception).
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static WaitHandle StartAndDrop(Exception failure)
    {
        var work = SharedWork<int>.Start(_ => throw failure);
        return ((IAsyncResult)work.Completion).AsyncWaitHandle;
    }

    private sealed class CountingContext : SynchronizationContext
    {
        private int _posts;

        public int PostCount => Volatile.Read(ref _posts);

        public override void Post(SendOrPostCallback d, object? state) => Interlocked.Increment(ref _posts);

        public override void Send(SendOrPostCallback d, object? state) => Interlocked.Increment(ref _posts);
    }
}

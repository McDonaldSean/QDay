// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Azure.Internal;

/// <summary>
/// One piece of work that several callers share (the tenant lookup, the Resource Graph query of a batch), and that stops when nobody waits for it any more.
/// The work runs on the thread pool, never on a caller's thread, so that it cannot capture a caller's <see cref="SynchronizationContext"/>. It runs with a
/// cancellation token of its own, which is not the token of any caller: a caller that gives up does not fail the others, and the work is cancelled only when the
/// last caller that waited for it has given up.
/// <para>
/// The owner decides the rest, under its own lock, so that a caller can never join work that is being cancelled: it calls <see cref="Join"/> for every caller that starts
/// to wait, and <see cref="Leave"/> for every caller that stops waiting because its own token was cancelled. When <see cref="Leave"/> says that the last waiter has gone
/// and the work has not finished, the owner forgets this object (so that no new caller can join it) and then calls <see cref="Cancel"/>. Work that has finished stays
/// as it is, whether it succeeded or failed; only the owner decides whether a failure is kept.
/// </para>
/// <para>
/// A failure that no caller observes (every caller has gone) is observed here, so that it does not end as an unobserved task exception.
/// </para>
/// </summary>
/// <typeparam name="T">The result of the work.</typeparam>
internal sealed class SharedWork<T>
{
    private readonly Action _cancel;
    private int _waiters;

    private SharedWork(Task<T> completion, Action cancel)
    {
        Completion = completion;
        _cancel = cancel;
    }

    /// <summary>Gets the task that ends with the work. A caller waits for it with its own token (<c>WaitAsync</c>).</summary>
    public Task<T> Completion { get; }

    /// <summary>Starts the work on the thread pool.</summary>
    /// <param name="work">The work. It gets the token of the work, which is cancelled by <see cref="Cancel"/>.</param>
    /// <returns>The shared work, with no waiter yet.</returns>
    public static SharedWork<T> Start(Func<CancellationToken, Task<T>> work)
    {
        ArgumentNullException.ThrowIfNull(work);

        // The source is not disposed: it has no timer and is linked to nothing, so it holds no resource, and Dispose must not run at the same time as Cancel, which
        // can happen when the work ends in the middle of a cancellation. It is in the closures of the work and of the delegate that cancels it, and nowhere else.
        var source = new CancellationTokenSource();
        var completion = Task.Run(() => work(source.Token), CancellationToken.None);

        // A failure that happens after every caller has stopped waiting must not end as an exception that nobody observed.
        _ = completion.ContinueWith(static task => task.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);

        return new SharedWork<T>(completion, source.Cancel);
    }

    /// <summary>Counts one more caller that waits. Call it under the lock of the owner.</summary>
    public void Join() => _waiters++;

    /// <summary>
    /// Counts out a caller that stopped waiting because its own token was cancelled. Call it under the lock of the owner.
    /// </summary>
    /// <returns><see langword="true"/> when that was the last waiter and the work has not finished: the owner forgets the work and cancels it.</returns>
    public bool Leave()
    {
        _waiters--;
        return _waiters == 0 && !Completion.IsCompleted;
    }

    /// <summary>Cancels the work. Call it after <see cref="Leave"/> said so, and after the owner forgot the work, under the same lock.</summary>
    public void Cancel() => _cancel();
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Azure.Tests;

/// <summary>
/// Holds the requests that a test of the replay handler wants in flight, without a sleep or a clock. A request that comes to <see cref="HoldAsync"/> says that it has arrived
/// (<see cref="Arrived"/>), says when its cancellation token is cancelled (<see cref="SawCancellation"/>), and ends when the test calls <see cref="Release"/>, or when its token is cancelled.
/// The thirty seconds are only a net that turns a hang into a failure: the order of the events is decided by the gates.
/// </summary>
internal sealed class HeldRequests
{
    private static readonly TimeSpan Net = TimeSpan.FromSeconds(30);

    private readonly TaskCompletionSource _arrived = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _sawCancellation = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _release = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _arrivals;

    /// <summary>Gets how many requests have come to <see cref="HoldAsync"/>.</summary>
    public int Arrivals => Volatile.Read(ref _arrivals);

    /// <summary>Gets a task that ends when the first request has arrived.</summary>
    public Task Arrived => _arrived.Task.WaitAsync(Net);

    /// <summary>Gets a task that ends when the cancellation token of a held request was cancelled.</summary>
    public Task SawCancellation => _sawCancellation.Task.WaitAsync(Net);

    /// <summary>Gets a value indicating whether a held request has seen its token cancelled so far.</summary>
    public bool HasSeenCancellation => _sawCancellation.Task.IsCompleted;

    /// <summary>Lets every held request, and every later one, go on.</summary>
    public void Release() => _release.TrySetResult();

    /// <summary>
    /// Holds the request until <see cref="Release"/>. When <paramref name="honourCancellation"/> is true the request ends with a cancellation as soon as its token is cancelled, like a real
    /// transport; when it is false the request ignores the token and still ends only at <see cref="Release"/> (a transport that does not look at the token).
    /// </summary>
    /// <param name="answer">Builds the answer, after the release.</param>
    /// <param name="cancellationToken">The token of the request.</param>
    /// <param name="honourCancellation">Whether the request ends when its token is cancelled.</param>
    /// <returns>The answer.</returns>
    public async Task<HttpResponseMessage> HoldAsync(Func<HttpResponseMessage> answer, CancellationToken cancellationToken, bool honourCancellation = true)
    {
        Interlocked.Increment(ref _arrivals);
        _arrived.TrySetResult();
        using var registration = cancellationToken.Register(() => _sawCancellation.TrySetResult());

        if (honourCancellation)
        {
            try
            {
                await _release.Task.WaitAsync(Net, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                // The callbacks of a token run in the reverse order of their registration, and the wait above has registered one after the one of this class: the wait can end this
                // method, and dispose the registration, before that callback has run. The catch makes sure that the cancellation is seen.
                _sawCancellation.TrySetResult();
                throw;
            }
        }
        else
        {
            await _release.Task.WaitAsync(Net, CancellationToken.None).ConfigureAwait(false);
        }

        return answer();
    }

    /// <summary>
    /// Lets work that was queued to the thread pool before this call, and work that it queued in turn, run. It proves nothing without a clock: it gives a request that a wrong
    /// implementation would still send a chance to be sent before the test looks.
    /// </summary>
    /// <param name="rounds">How many rounds of work items to queue.</param>
    /// <returns>A task that ends when the last round has run.</returns>
    public static async Task SettleAsync(int rounds = 100)
    {
        for (var round = 0; round < rounds; round++)
        {
            await Task.Run(static () => { }).ConfigureAwait(false);
        }
    }
}

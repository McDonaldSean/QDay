// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Model;

namespace QDay.Azure.Internal;

/// <summary>What a failure of a call was mapped to: the reason and the short error code of <see cref="AzureErrors"/>.</summary>
/// <param name="Reason">The reason.</param>
/// <param name="Code">The error code. It holds nothing of the answer of the service.</param>
internal readonly record struct CallFailure(SkipReason Reason, string Code);

/// <summary>What <see cref="MappedCall.RunAsync{T}"/> gives back: the value of the call, or the failure that it was mapped to.</summary>
/// <typeparam name="T">The type of the value.</typeparam>
/// <param name="Value">The value, when the call did not fail.</param>
/// <param name="Failure">The failure, when the call failed in a way that <see cref="AzureErrors"/> knows.</param>
internal readonly record struct MappedResult<T>(T? Value, CallFailure? Failure);

/// <summary>
/// Runs one call (an SDK call, or QDay's own code around one) and applies the one rule that every mapping <c>try</c> of scope resolution and of the analyzer follows. The <c>try</c>
/// holds the awaited call and nothing else. Two <c>catch</c> clauses, in this order:
/// <list type="number">
/// <item>An integrity failure that something wrapped is thrown itself, with its own stack (<see cref="AzureErrors.ThrowIntegrityFailure(Exception)"/>), so that a caller that catches
/// <see cref="ReadOnlyGuardException"/> sees it and not the wrapper.</item>
/// <item>Any other failure that <see cref="AzureErrors"/> knows. The first statement of the clause is a check of the caller's token, so a caller that cancelled gets an
/// <see cref="OperationCanceledException"/> with its own token and no inner exception (the message of the original can quote a body), and nothing is reported for the request that was in
/// flight. Otherwise the failure is returned as a <see cref="CallFailure"/>. The check is made inside the clause and not in its filter, so that a cancellation that arrives
/// while the filter is evaluated cannot be missed.</item>
/// </list>
/// An exception that <see cref="AzureErrors"/> does not know (a bug, a refusal of the guard) is thrown as it is, also when the caller cancelled.
/// </summary>
internal static class MappedCall
{
    /// <summary>Runs the call.</summary>
    /// <typeparam name="T">The type of the value of the call.</typeparam>
    /// <param name="call">The call. Only an SDK call, or QDay's own code around one, may be in it.</param>
    /// <param name="ownCall">
    /// <see langword="false"/> for a call that is only an SDK call (mapped by <see cref="AzureErrors.TryMap(Exception, out SkipReason, out string)"/>, which takes the wide net of unreadable answers),
    /// <see langword="true"/> for QDay's own code around an SDK call (mapped by <see cref="AzureErrors.TryMapOwnCall(Exception, out SkipReason, out string)"/>, where a bug is not taken for an unreadable answer).
    /// </param>
    /// <param name="cancellationToken">The caller's token.</param>
    /// <returns>The value, or the failure the exception was mapped to.</returns>
    /// <exception cref="OperationCanceledException">The caller cancelled and the call failed in a way that <see cref="AzureErrors"/> knows.</exception>
    public static async Task<MappedResult<T>> RunAsync<T>(Func<Task<T>> call, bool ownCall, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(call);

        try
        {
            return new MappedResult<T>(await call().ConfigureAwait(false), null);
        }
        catch (Exception exception) when (AzureErrors.IsWrappedIntegrityFailure(exception))
        {
            AzureErrors.ThrowIntegrityFailure(exception);
            throw;
        }
        catch (Exception exception) when (Map(exception, ownCall, out var reason, out var code))
        {
            // A caller that cancelled gets the cancellation, whatever known failure came back (a torn-down connection throws an IOException, for example).
            // The mapping does not look at the token, so this is the one place that decides.
            cancellationToken.ThrowIfCancellationRequested();

            return new MappedResult<T>(default, new CallFailure(reason, code));
        }
    }

    private static bool Map(Exception exception, bool ownCall, out SkipReason reason, out string code) =>
        ownCall ? AzureErrors.TryMapOwnCall(exception, out reason, out code) : AzureErrors.TryMap(exception, out reason, out code);
}

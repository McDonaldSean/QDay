// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;

using Azure.ResourceManager.ResourceGraph;
using Azure.ResourceManager.ResourceGraph.Models;

namespace QDay.Azure.Internal;

/// <summary>The rows of one Resource Graph query, from every page.</summary>
internal sealed record ResourceGraphRows
{
    /// <summary>Gets the rows, each a detached JSON object, in the order the service returned them.</summary>
    public required IReadOnlyList<JsonElement> Rows { get; init; }

    /// <summary>Gets a value indicating whether the service may have more rows than were read: a skip token repeated, the service truncated the result without a token to continue, or the page limit was reached while the last page still carried a skip token.</summary>
    public required bool Truncated { get; init; }
}

/// <summary>
/// Runs one Resource Graph query over a list of subscriptions or over one management group and follows the skip token to the end.
/// A failure is not caught here: the SDK's exception goes to the caller, with two exceptions. The first: when the tenant listing or the query call fails because the
/// answer could not be read (see <see cref="AzureErrors.IsUnreadableAnswer(Exception)"/>), the caller gets an <see cref="InvalidDataException"/> with a fixed
/// message and no inner exception, because the message of the SDK's exception can quote the body. The data that is read here and found to be wrong
/// is an <see cref="InvalidDataException"/> too, with a fixed message. An <see cref="AggregateException"/> (the SDK throws one when its retries run out) is judged by
/// its last attempt, so one whose last attempt could not be read becomes that fixed <see cref="InvalidDataException"/> as well, and its text cannot quote a body.
/// An exception of the credential does not get here as an unreadable answer: the credential wrapper has made it an <c>AuthenticationFailedException</c>, which is not replaced.
/// The second is a caller that cancelled, described below.
/// <para>
/// A caller that cancelled gets an <see cref="OperationCanceledException"/> whose token is the caller's, with no inner exception, whenever the request in flight came back
/// with a failure that <see cref="AzureErrors.TryMap"/> knows (a service answer such as 401, 403, 429 or 500, a network failure, a timeout, a failure of the credential, an
/// answer that could not be read). It does not get the SDK's exception then, and not the fixed <see cref="InvalidDataException"/>. When the caller did not cancel, the
/// SDK's exception goes to the caller as before. An exception that <see cref="AzureErrors.TryMap"/> does not map and a refusal of the read-only guard are thrown
/// as they are, also when the caller cancelled. A refusal of the guard that arrives wrapped in another exception (the rule of an integrity failure found however it is wrapped, see
/// <see cref="AzureErrors.FindIntegrity(Exception)"/>) is rethrown as itself, with its own stack, and not as the wrapper. That is not every bug: <see cref="AzureErrors.TryMap"/> takes an <see cref="InvalidOperationException"/> or an
/// <see cref="ArgumentException"/> for an answer that could not be read. The loop that follows the skip token looks at the token after every answer, before it reads it:
/// a caller that cancelled gets the cancellation and not a claim about the answer, also when the answer was the last page, and no further page is asked for.
/// The tenant lookup is shared and goes on without a caller that cancelled, as long as another caller still waits for it: a failure that happens in it after that, a refusal of the guard
/// too, is thrown by the next call, not by this one. When the last caller that waited for it has cancelled, the lookup is cancelled and forgotten (see <see cref="SharedWork{T}"/>).
/// </para>
/// <para>
/// The loop that follows the skip token ends after <see cref="MaxPages"/> pages; when the last of them still carries a skip token, the rows read so far are returned marked as truncated.
/// </para>
/// </summary>
internal sealed class ResourceGraphClient
{
    /// <summary>
    /// The most pages that one query reads. The loop ends on its own when the service stops giving a skip token or repeats one, but a service (or a proxy that stands for it) that keeps
    /// answering a new token would otherwise keep the query, and the credential of the caller, busy for ever. When the limit is reached the rows read so far are returned and the answer is
    /// marked as truncated, which the callers already report (a skipped entry or an unresolved target with <c>ResultTruncated</c>).
    /// </summary>
    internal const int MaxPages = 1000;

    private readonly TenantCache _tenants;
    private readonly int? _pageSize;

    /// <summary>Initializes a new instance of the <see cref="ResourceGraphClient"/> class.</summary>
    /// <param name="tenants">Finds the tenant the query is sent through.</param>
    /// <param name="pageSize">The number of rows to ask for per page, or <see langword="null"/> to leave it to the service.</param>
    public ResourceGraphClient(TenantCache tenants, int? pageSize)
    {
        ArgumentNullException.ThrowIfNull(tenants);
        _tenants = tenants;
        _pageSize = pageSize;
    }

    /// <summary>Runs a query over some subscriptions.</summary>
    /// <param name="query">The query.</param>
    /// <param name="subscriptionIds">The subscription IDs.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The rows and whether they may be incomplete.</returns>
    public Task<ResourceGraphRows> QueryAsync(string query, IReadOnlyList<string> subscriptionIds, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(query);
        ArgumentNullException.ThrowIfNull(subscriptionIds);

        return RunAsync(query, subscriptionIds, null, cancellationToken);
    }

    /// <summary>Runs a query over one management group.</summary>
    /// <param name="query">The query.</param>
    /// <param name="managementGroupId">The management group ID.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The rows and whether they may be incomplete.</returns>
    public Task<ResourceGraphRows> QueryManagementGroupAsync(string query, string managementGroupId, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(query);
        ArgumentException.ThrowIfNullOrEmpty(managementGroupId);

        return RunAsync(query, null, managementGroupId, cancellationToken);
    }

    private async Task<ResourceGraphRows> RunAsync(string query, IReadOnlyList<string>? subscriptionIds, string? managementGroupId, CancellationToken cancellationToken)
    {
        var rows = new List<JsonElement>();
        var seenTokens = new HashSet<string>(StringComparer.Ordinal);
        string? token = null;
        var truncated = false;
        var pages = 0;

        while (true)
        {
            var content = new ResourceQueryContent(query)
            {
                Options = new ResourceQueryRequestOptions { ResultFormat = ResultFormat.ObjectArray, Top = _pageSize, SkipToken = token },
            };
            if (subscriptionIds is not null)
            {
                foreach (var id in subscriptionIds)
                {
                    content.Subscriptions.Add(id);
                }
            }

            if (managementGroupId is not null)
            {
                content.ManagementGroups.Add(managementGroupId);
            }

            var result = await SendAsync(content, cancellationToken).ConfigureAwait(false);

            // Once the caller has cancelled, what came back is not looked at (the caller gets the cancellation, not a claim about the answer),
            // and no further page is asked for, also when a transport does not look at the token.
            cancellationToken.ThrowIfCancellationRequested();

            ReadRows(result.Data, rows);

            token = result.SkipToken;
            if (string.IsNullOrEmpty(token))
            {
                truncated = result.ResultTruncated == ResultTruncated.True;
                break;
            }

            if (!seenTokens.Add(token))
            {
                truncated = true;
                break;
            }

            // The service gives a new token every time: stop here with what was read, and say that it may be incomplete.
            if (++pages >= MaxPages)
            {
                truncated = true;
                break;
            }
        }

        return new ResourceGraphRows { Rows = rows, Truncated = truncated };
    }

    // The try block holds the SDK calls and nothing else, so that a bug in QDay's own logic is never taken for a bad answer from the service.
    // The replacement has no inner exception: the message of the original can quote the body. An InvalidDataException is QDay's own (the credential
    // sees no tenant) and stays as it is. A caller that cancelled gets the cancellation whatever known failure came back (the first clause).
    private async Task<ResourceQueryResult> SendAsync(ResourceQueryContent content, CancellationToken cancellationToken)
    {
        try
        {
            var tenant = await _tenants.GetAsync(cancellationToken).ConfigureAwait(false);
            var response = await tenant.GetResourcesAsync(content, cancellationToken).ConfigureAwait(false);
            return response.Value;
        }
        catch (Exception exception) when (AzureErrors.IsWrappedIntegrityFailure(exception))
        {
            // A refusal of the guard that something wrapped: the caller gets the refusal itself, not the wrapper, also when it cancelled.
            AzureErrors.ThrowIntegrityFailure(exception);
            throw;
        }
        catch (Exception exception) when (cancellationToken.IsCancellationRequested && AzureErrors.TryMap(exception, out _, out _))
        {
            // The caller cancelled, and what came back is a failure of the request (not a bug, not a refusal of the guard).
            // No inner exception: the message of the original can quote the body.
            throw new OperationCanceledException(cancellationToken);
        }
        catch (Exception exception) when (exception is not InvalidDataException && AzureErrors.IsUnreadableAnswer(exception))
        {
            // The token can be cancelled between the two filters: a caller that cancelled gets the cancellation, not a claim about the answer.
            cancellationToken.ThrowIfCancellationRequested();

            throw new InvalidDataException("Resource Manager answered with data that could not be read.");
        }
    }

    private static void ReadRows(BinaryData? data, List<JsonElement> rows)
    {
        if (data is null)
        {
            throw new InvalidDataException("Resource Graph answered without data.");
        }

        try
        {
            using var document = JsonDocument.Parse(data.ToMemory());
            if (document.RootElement.ValueKind != JsonValueKind.Array)
            {
                throw new InvalidDataException("Resource Graph answered with data that is not an array of rows.");
            }

            foreach (var row in document.RootElement.EnumerateArray())
            {
                rows.Add(row.Clone());
            }
        }
        catch (JsonException)
        {
            throw new InvalidDataException("Resource Graph answered with data that is not valid JSON.");
        }
    }
}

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

    /// <summary>Gets a value indicating whether the service may have more rows than were read: a skip token repeated, or the result was truncated without a token to continue.</summary>
    public required bool Truncated { get; init; }
}

/// <summary>
/// Runs one Resource Graph query over a list of subscriptions or over one management group and follows the skip token to the end.
/// A failure is not caught here: the SDK's exception goes to the caller. The one exception to that: when the tenant listing or the query call fails because the
/// answer could not be read (see <see cref="AzureErrors.IsUnreadableAnswer(Exception)"/>), the caller gets an <see cref="InvalidDataException"/> with a fixed
/// message and no inner exception, because the message of the SDK's exception can quote the body. The data that is read here and found to be wrong
/// is an <see cref="InvalidDataException"/> too, with a fixed message. A caller that cancelled gets the cancellation and not that replacement.
/// An exception of the credential does not get here as an unreadable answer: the credential wrapper has made it an <c>AuthenticationFailedException</c>, which is not replaced.
/// </summary>
internal sealed class ResourceGraphClient
{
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
        }

        return new ResourceGraphRows { Rows = rows, Truncated = truncated };
    }

    // The try block holds the SDK calls and nothing else, so that a bug in QDay's own logic is never taken for a bad answer from the service.
    // The replacement has no inner exception: the message of the original can quote the body. An InvalidDataException is QDay's own (the credential
    // sees no tenant) and stays as it is.
    private async Task<ResourceQueryResult> SendAsync(ResourceQueryContent content, CancellationToken cancellationToken)
    {
        try
        {
            var tenant = await _tenants.GetAsync(cancellationToken).ConfigureAwait(false);
            var response = await tenant.GetResourcesAsync(content, cancellationToken).ConfigureAwait(false);
            return response.Value;
        }
        catch (Exception exception) when (exception is not InvalidDataException && AzureErrors.IsUnreadableAnswer(exception))
        {
            // A caller that cancelled gets the cancellation, not a claim about the answer.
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

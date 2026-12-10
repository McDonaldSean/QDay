// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Text.Json;

namespace QDay.Azure.Internal;

/// <summary>One subscription as the query of <see cref="ResourceGraphQueries.Subscriptions"/> returns it.</summary>
internal sealed record SubscriptionRecord
{
    /// <summary>Gets the subscription ID in lower case.</summary>
    public required string SubscriptionId { get; init; }

    /// <summary>Gets the display name (the row's <c>name</c>), if the row has one.</summary>
    public string? DisplayName { get; init; }

    /// <summary>Gets the tenant ID, if the row has one.</summary>
    public string? TenantId { get; init; }

    /// <summary>Gets the subscription state, for example <c>Enabled</c>, if the row has one.</summary>
    public string? State { get; init; }

    /// <summary>Reads one row. A row without a GUID <c>subscriptionId</c> is dropped.</summary>
    /// <param name="row">The row, a JSON object.</param>
    /// <param name="record">The subscription, or <see langword="null"/> when the row is dropped.</param>
    /// <returns><see langword="true"/> when the row was read.</returns>
    public static bool TryRead(JsonElement row, [NotNullWhen(true)] out SubscriptionRecord? record)
    {
        if (!GuidText.TryNormalize(GraphJson.GetString(row, "subscriptionId"), out var subscriptionId))
        {
            record = null;
            return false;
        }

        record = new SubscriptionRecord
        {
            SubscriptionId = subscriptionId,
            DisplayName = GraphJson.GetString(row, "name"),
            TenantId = GraphJson.GetString(row, "tenantId"),
            State = GraphJson.GetString(row, "state"),
        };
        return true;
    }

    /// <summary>Reads every row of a result that is a JSON array, in order, and counts the rows that were dropped.</summary>
    /// <param name="rows">The <c>data</c> of the result, a JSON array. Anything else gives no rows.</param>
    /// <param name="dropped">The number of rows that were dropped.</param>
    /// <returns>The subscriptions.</returns>
    public static IReadOnlyList<SubscriptionRecord> ReadAll(JsonElement rows, out int dropped)
    {
        var records = new List<SubscriptionRecord>();
        dropped = 0;
        if (rows.ValueKind != JsonValueKind.Array)
        {
            return records;
        }

        foreach (var row in rows.EnumerateArray())
        {
            if (TryRead(row, out var record))
            {
                records.Add(record);
            }
            else
            {
                dropped++;
            }
        }

        return records;
    }
}

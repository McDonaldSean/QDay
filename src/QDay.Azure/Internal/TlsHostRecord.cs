// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Text.Json;

namespace QDay.Azure.Internal;

/// <summary>
/// One resource of the queries of <see cref="ResourceGraphQueries.TlsSiteHosts"/> and <see cref="ResourceGraphQueries.TlsFrontDoorHosts"/> and the host names it serves: an App Service or Functions site (<c>microsoft.web/sites</c>: <c>enabledHostNames</c>
/// and <c>hostNames</c>) or an Azure Front Door endpoint (<c>microsoft.cdn/profiles/afdendpoints</c>: <c>hostName</c>). These are the only places a TLS probe takes a host name from: names that
/// the scan found in the customer's own resources.
/// </summary>
internal sealed record TlsHostRecord
{
    /// <summary>The most host names that one resource contributes. A site can bind many custom domains; more than this are not probed and are counted in the log.</summary>
    public const int MaxHostsPerResource = 100;

    // Characters that give a path or a URL another meaning.
    private static readonly SearchValues<char> UnsafeIdCharacters = SearchValues.Create("?#%\\\"<>");

    private const string SiteType = "microsoft.web/sites";
    private const string FrontDoorEndpointType = "microsoft.cdn/profiles/afdendpoints";

    /// <summary>Gets the Resource Manager ID of the resource.</summary>
    public required string Id { get; init; }

    /// <summary>Gets the Azure region, if the row has one.</summary>
    public string? Location { get; init; }

    /// <summary>Gets the subscription ID in lower case.</summary>
    public required string SubscriptionId { get; init; }

    /// <summary>Gets the tenant ID, if the row has one.</summary>
    public string? TenantId { get; init; }

    /// <summary>Gets the host names, in lower case, without duplicates, in the order the row gave them. A name that is not a plain DNS name (an IP address in any notation, a wildcard), and a name of the Kudu site of App Service are left out.</summary>
    public required IReadOnlyList<string> Hosts { get; init; }

    /// <summary>Gets how many names the row gave that were left out or beyond <see cref="MaxHostsPerResource"/>.</summary>
    public int Dropped { get; init; }

    /// <summary>
    /// Reads one row. A row is dropped (the method returns <see langword="false"/>) unless it has an <c>id</c> of a resource in the subscription of its <c>subscriptionId</c> (clean text, no character that
    /// gives a path another meaning) and a <c>type</c> that is a site or a Front Door endpoint. Everything else is read tolerantly. A row without a usable host name is read, with no hosts.
    /// </summary>
    /// <param name="row">The row, a JSON object.</param>
    /// <param name="record">The resource, or <see langword="null"/> when the row is dropped.</param>
    /// <returns><see langword="true"/> when the row was read.</returns>
    public static bool TryRead(JsonElement row, [NotNullWhen(true)] out TlsHostRecord? record)
    {
        record = null;

        var id = GraphJson.GetString(row, "id");
        var type = GraphJson.GetString(row, "type");
        if (id is null || type is null || !GuidText.TryNormalize(GraphJson.GetString(row, "subscriptionId"), out var subscriptionId) || !IsIdInSubscription(id, subscriptionId))
        {
            return false;
        }

        var candidates = new List<string>();
        if (string.Equals(type, SiteType, StringComparison.OrdinalIgnoreCase))
        {
            AddAll(row, "enabledHostNames", candidates);
            AddAll(row, "hostNames", candidates);
        }
        else if (string.Equals(type, FrontDoorEndpointType, StringComparison.OrdinalIgnoreCase))
        {
            if (GraphJson.GetString(row, "hostName") is { } hostName)
            {
                candidates.Add(hostName);
            }
        }
        else
        {
            return false;
        }

        var hosts = new List<string>();
        var dropped = 0;
        foreach (var candidate in candidates)
        {
            if (!TlsHostNames.TryNormalize(candidate, out var host))
            {
                dropped++;
            }
            else if (hosts.Contains(host, StringComparer.Ordinal))
            {
                // The same name twice (enabledHostNames and hostNames overlap) is one host, not a dropped one.
            }
            else if (hosts.Count >= MaxHostsPerResource)
            {
                dropped++;
            }
            else
            {
                hosts.Add(host);
            }
        }

        record = new TlsHostRecord
        {
            Id = id,
            Location = GraphJson.GetString(row, "location"),
            SubscriptionId = subscriptionId,
            TenantId = GraphJson.GetString(row, "tenantId"),
            Hosts = hosts,
            Dropped = dropped,
        };
        return true;
    }

    private static void AddAll(JsonElement row, string name, List<string> candidates)
    {
        if (row.ValueKind != JsonValueKind.Object || !row.TryGetProperty(name, out var array) || array.ValueKind != JsonValueKind.Array)
        {
            return;
        }

        foreach (var entry in array.EnumerateArray())
        {
            // A name that is not text, or not clean text, is simply not a host name.
            if (entry.ValueKind == JsonValueKind.String && GraphJson.CleanText(entry.GetString()) is { } text)
            {
                candidates.Add(text);
            }
        }
    }

    // /subscriptions/{guid}/resourceGroups/{group}/providers/{namespace}/{type}/{name}[/...]: at least 9 segments, the subscription of the row, and nothing that gives a path or a URL another meaning.
    private static bool IsIdInSubscription(string id, string subscriptionId)
    {
        var segments = id.Split('/');
        return segments.Length >= 9
            && segments[0].Length == 0
            && segments[1].Equals("subscriptions", StringComparison.OrdinalIgnoreCase)
            && GuidText.TryNormalize(segments[2], out var idSubscription)
            && string.Equals(idSubscription, subscriptionId, StringComparison.Ordinal)
            && segments[3].Equals("resourceGroups", StringComparison.OrdinalIgnoreCase)
            && id.AsSpan().IndexOfAny(UnsafeIdCharacters) < 0;
    }
}

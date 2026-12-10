// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Model;

namespace QDay.Reporting;

/// <summary>A scan result together with the name and version of the tool that produced it. Every report writer takes one.</summary>
public sealed class ScanReport
{
    private readonly Dictionary<string, CryptoAsset> _assetsById;

    /// <summary>Creates a report over a scan result.</summary>
    /// <param name="result">The scan result to report on.</param>
    /// <param name="toolVersion">The version of the tool that produced the result.</param>
    /// <param name="toolName">The name of the tool that produced the result.</param>
    /// <exception cref="ArgumentNullException"><paramref name="result"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="toolVersion"/> or <paramref name="toolName"/> is null, empty or white space.</exception>
    public ScanReport(ScanResult result, string toolVersion, string toolName = "QDay")
    {
        ArgumentNullException.ThrowIfNull(result);
        ArgumentException.ThrowIfNullOrWhiteSpace(toolVersion);
        ArgumentException.ThrowIfNullOrWhiteSpace(toolName);

        Result = result;
        ToolVersion = toolVersion;
        ToolName = toolName;

        _assetsById = new Dictionary<string, CryptoAsset>(result.Assets.Count, StringComparer.Ordinal);
        foreach (var asset in result.Assets)
        {
            // The first asset with an ID wins. An asset without an ID (the model says it always has one, but a careless
            // deserializer can leave it null) cannot be looked up, so it is left out instead of stopping the report.
            if (asset.Id is not null)
            {
                _assetsById.TryAdd(asset.Id, asset);
            }
        }
    }

    /// <summary>Gets the scan result the report is about.</summary>
    public ScanResult Result { get; }

    /// <summary>Gets the name of the tool that produced the result.</summary>
    public string ToolName { get; }

    /// <summary>Gets the version of the tool that produced the result.</summary>
    public string ToolVersion { get; }

    /// <summary>Finds an asset of the result by its ID, comparing ordinally.</summary>
    /// <param name="assetId">The asset ID to look for.</param>
    /// <returns>
    /// The asset, or <see langword="null"/> when the result has none with that ID, or when <paramref name="assetId"/> is null (the
    /// model says a finding always has an asset ID, but a careless deserializer can leave it null). When several share the ID, the
    /// first one.
    /// </returns>
    public CryptoAsset? FindAsset(string? assetId) => assetId is null ? null : _assetsById.GetValueOrDefault(assetId);
}

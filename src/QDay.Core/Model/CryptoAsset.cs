// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Collections.ObjectModel;

namespace QDay.Core.Model;

/// <summary>Something that uses cryptography: a certificate, a key or a protocol configuration.</summary>
public sealed record CryptoAsset
{
    /// <summary>Gets the ID, stable and unique within a scan.</summary>
    public required string Id { get; init; }

    /// <summary>Gets the kind of asset.</summary>
    public required CryptoAssetKind Kind { get; init; }

    /// <summary>Gets the display name.</summary>
    public required string Name { get; init; }

    /// <summary>Gets where the asset lives.</summary>
    public required AssetLocation Location { get; init; }

    /// <summary>Gets the algorithms the asset uses, with their roles.</summary>
    public required IReadOnlyList<AlgorithmUse> Algorithms { get; init; }

    /// <summary>Gets the certificate details, for a certificate.</summary>
    public CertificateDetails? Certificate { get; init; }

    /// <summary>Gets who can change the asset.</summary>
    public Remediability Remediability { get; init; } = Remediability.CustomerControlled;

    /// <summary>Gets provider-specific properties; empty by default.</summary>
    public IReadOnlyDictionary<string, string> Properties { get; init; } = ReadOnlyDictionary<string, string>.Empty;
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Azure.Tests;

/// <summary>The OIDs of the algorithm tables of QDay.Core that the tests use.</summary>
internal static class SyntheticCertificates
{
    /// <summary>ML-DSA-65, which the tables classify as safe, as a public key and as a signature algorithm.</summary>
    public const string MlDsa65 = "2.16.840.1.101.3.4.3.18";
}

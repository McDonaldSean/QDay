// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using QDay.Core.Model;
using QDay.Core.Scoring;

namespace QDay.Azure.Internal;

/// <summary>The step from an asset to its verdict (findings, in order), in one place so that the vault scan and the extension methods of <see cref="KeyVaultExtensions"/> cannot disagree.</summary>
internal static class KeyVaultVerdicts
{
    /// <summary>Evaluates a certificate asset and puts its findings in order.</summary>
    /// <param name="asset">The asset.</param>
    /// <param name="evaluator">The evaluator.</param>
    /// <returns>The scanned certificate.</returns>
    public static ScannedCertificate Certificate(CryptoAsset asset, FindingEvaluator evaluator) =>
        new() { Asset = asset, Findings = CertificateOrdering.OrderFindings(evaluator.Evaluate(asset)) };

    /// <summary>Evaluates a key asset and puts its findings in order.</summary>
    /// <param name="asset">The asset.</param>
    /// <param name="evaluator">The evaluator.</param>
    /// <returns>The scanned key.</returns>
    public static ScannedKey Key(CryptoAsset asset, FindingEvaluator evaluator) =>
        new() { Asset = asset, Findings = CertificateOrdering.OrderFindings(evaluator.Evaluate(asset)) };
}

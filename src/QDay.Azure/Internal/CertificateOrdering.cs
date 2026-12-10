// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Model;

namespace QDay.Azure.Internal;

/// <summary>The two orderings of a Key Vault scan result, in one place so that they can be tested with data in which the order matters.</summary>
internal static class CertificateOrdering
{
    /// <summary>Orders the findings of one certificate: highest score first, then rule ID (ordinal).</summary>
    /// <param name="findings">The findings.</param>
    /// <returns>A new list with the findings in order.</returns>
    public static List<Finding> OrderFindings(IEnumerable<Finding> findings)
    {
        ArgumentNullException.ThrowIfNull(findings);

        return [.. findings.OrderByDescending(finding => finding.Score).ThenBy(finding => finding.RuleId, StringComparer.Ordinal)];
    }

    /// <summary>Orders the certificates of one scan: highest score first, then asset name (ordinal).</summary>
    /// <param name="certificates">The certificates.</param>
    /// <returns>A new list with the certificates in order.</returns>
    public static List<VulnerableCertificate> OrderCertificates(IEnumerable<VulnerableCertificate> certificates)
    {
        ArgumentNullException.ThrowIfNull(certificates);

        return [.. certificates.OrderByDescending(certificate => certificate.Score).ThenBy(certificate => certificate.Asset.Name, StringComparer.Ordinal)];
    }
}

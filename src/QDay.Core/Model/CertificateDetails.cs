// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Core.Model;

/// <summary>The parts of an X.509 certificate that matter for a readiness scan. It never holds key material.</summary>
public sealed record CertificateDetails
{
    /// <summary>Gets the subject distinguished name.</summary>
    public required string Subject { get; init; }

    /// <summary>Gets the issuer distinguished name.</summary>
    public required string Issuer { get; init; }

    /// <summary>Gets the serial number as upper-case hex.</summary>
    public required string SerialNumber { get; init; }

    /// <summary>Gets the SHA-256 thumbprint as upper-case hex.</summary>
    public required string Sha256Thumbprint { get; init; }

    /// <summary>Gets the SHA-1 thumbprint as upper-case hex. It is an identifier only.</summary>
    public required string Sha1Thumbprint { get; init; }

    /// <summary>Gets the start of the validity period, in UTC.</summary>
    public required DateTimeOffset NotBefore { get; init; }

    /// <summary>Gets the end of the validity period, in UTC.</summary>
    public required DateTimeOffset NotAfter { get; init; }

    /// <summary>Gets a value indicating whether the certificate is a certificate authority.</summary>
    public required bool IsCertificateAuthority { get; init; }

    /// <summary>Gets the path length constraint, when there is one.</summary>
    public int? PathLengthConstraint { get; init; }

    /// <summary>Gets a value indicating whether the subject name bytes equal the issuer name bytes.</summary>
    public required bool IsSelfIssued { get; init; }

    /// <summary>Gets the subject alternative names as <c>DNS:name</c> or <c>IP:address</c>, in ordinal order.</summary>
    public IReadOnlyList<string> SubjectAlternativeNames { get; init; } = [];

    /// <summary>Gets the key usages (<c>digitalSignature</c>, <c>keyEncipherment</c>, ...) in a fixed order.</summary>
    public IReadOnlyList<string> KeyUsages { get; init; } = [];

    /// <summary>Gets the extended key usages (<c>serverAuth</c>, <c>clientAuth</c>, ...), or the OID when there is no name.</summary>
    public IReadOnlyList<string> ExtendedKeyUsages { get; init; } = [];
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Core.Model;

/// <summary>The kind of cryptographic asset.</summary>
public enum CryptoAssetKind
{
    /// <summary>Not known.</summary>
    Unknown = 0,

    /// <summary>An X.509 certificate.</summary>
    Certificate = 1,

    /// <summary>A key.</summary>
    Key = 2,

    /// <summary>A protocol configuration, such as a TLS policy.</summary>
    Protocol = 3,
}

/// <summary>What an algorithm does for the asset that uses it.</summary>
public enum AlgorithmRole
{
    /// <summary>Not known.</summary>
    Unknown = 0,

    /// <summary>The asset's own public key.</summary>
    PublicKey = 1,

    /// <summary>A signature: the one an issuer put on a certificate, or, for a key, that the key may be used to sign.</summary>
    Signature = 2,

    /// <summary>Key exchange or key agreement.</summary>
    KeyExchange = 3,

    /// <summary>Data encryption.</summary>
    Encryption = 4,

    /// <summary>Key wrapping.</summary>
    KeyWrap = 5,

    /// <summary>Integrity protection, such as a MAC or a hash.</summary>
    Integrity = 6,
}

/// <summary>What an attacker with a quantum computer could do to an asset's algorithm.</summary>
public enum ExposureType
{
    /// <summary>Not known.</summary>
    Unknown = 0,

    /// <summary>Forging identities or signatures.</summary>
    Authentication = 1,

    /// <summary>Reading recorded or stored data.</summary>
    Confidentiality = 2,
}

/// <summary>Who can change an asset.</summary>
public enum Remediability
{
    /// <summary>Not known.</summary>
    Unknown = 0,

    /// <summary>The customer can change it.</summary>
    CustomerControlled = 1,

    /// <summary>Only the cloud provider can change it.</summary>
    ProviderControlled = 2,
}

/// <summary>How urgent a finding is. The values ascend with urgency and must never be renumbered.</summary>
public enum FindingPriority
{
    /// <summary>Informational.</summary>
    Info = 0,

    /// <summary>Low.</summary>
    Low = 1,

    /// <summary>Medium.</summary>
    Medium = 2,

    /// <summary>High.</summary>
    High = 3,

    /// <summary>Critical.</summary>
    Critical = 4,
}

/// <summary>Why a resource was skipped or a target could not be resolved.</summary>
public enum SkipReason
{
    /// <summary>Not known.</summary>
    Unknown = 0,

    /// <summary>The caller lacks permission.</summary>
    Forbidden = 1,

    /// <summary>Authentication failed.</summary>
    AuthenticationFailed = 2,

    /// <summary>The credential belongs to a different tenant than the one requested.</summary>
    TenantMismatch = 3,

    /// <summary>A network rule denied access.</summary>
    NetworkDenied = 4,

    /// <summary>The service could not be reached.</summary>
    Unreachable = 5,

    /// <summary>The service throttled the request.</summary>
    Throttled = 6,

    /// <summary>The resource does not exist.</summary>
    NotFound = 7,

    /// <summary>The resource is of a kind the scanner does not support.</summary>
    Unsupported = 8,

    /// <summary>Any other error.</summary>
    Error = 9,
}

/// <summary>How far a scope got.</summary>
public enum ScopeStatus
{
    /// <summary>Not known.</summary>
    Unknown = 0,

    /// <summary>The analyzer finished without skipping anything.</summary>
    Completed = 1,

    /// <summary>The analyzer finished but skipped something.</summary>
    Partial = 2,

    /// <summary>The analyzer threw.</summary>
    Failed = 3,
}

/// <summary>How complete a scan was.</summary>
public enum ScanStatus
{
    /// <summary>Not known.</summary>
    Unknown = 0,

    /// <summary>
    /// Every (scope, analyzer) pair that ran finished cleanly: nothing was skipped, nothing failed and no target was unresolved.
    /// This includes a scan whose pairs found nothing of the supported kinds to examine.
    /// </summary>
    Complete = 1,

    /// <summary>Some pair read something (examined a resource or reported an asset), and something was skipped, failed or could not be resolved.</summary>
    Partial = 2,

    /// <summary>No pair ran, or pairs ran but none read anything and there was a problem (a skipped resource, a failed pair or an unresolved target).</summary>
    NothingScanned = 3,
}

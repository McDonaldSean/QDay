// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Globalization;

namespace QDay.Azure.Internal.Tls;

/// <summary>What one probe (one connection, one ClientHello) found out.</summary>
internal enum TlsProbeKind
{
    /// <summary>A HelloRetryRequest: a TLS 1.3 server that asks the client to retry with a key share for a group. The group it names is the one it selected.</summary>
    HelloRetryRequest = 1,

    /// <summary>A ServerHello: TLS 1.2 (the cipher suite says how keys are established), or TLS 1.3 with a key share.</summary>
    ServerHello = 2,

    /// <summary>A TLS alert instead of a hello, for example <c>handshake_failure</c> (40) or <c>insufficient_security</c> (71).</summary>
    Alert = 3,

    /// <summary>The server closed the connection without sending anything.</summary>
    Closed = 4,

    /// <summary>The reply is not a well-formed hello or alert (not TLS at all, truncated, too large, a field that is not allowed, or a group or suite that was not offered).</summary>
    Malformed = 5,

    /// <summary>The connection or the reply did not come in time.</summary>
    Timeout = 6,

    /// <summary>The server refused the connection.</summary>
    Refused = 7,

    /// <summary>The name does not resolve to an address.</summary>
    NameNotResolved = 8,

    /// <summary>The network could not reach the server (no route, unreachable, reset while connecting).</summary>
    Unreachable = 9,

    /// <summary>The name resolves only to addresses that a probe never connects to (loopback, link-local, multicast and the like).</summary>
    AddressNotAllowed = 10,
}

/// <summary>The result of one probe. Only the fields of its <see cref="Kind"/> are set.</summary>
internal sealed record TlsProbeResult
{
    /// <summary>Gets what happened.</summary>
    public required TlsProbeKind Kind { get; init; }

    /// <summary>Gets the version that the server selected: 0x0304 for TLS 1.3 (supported_versions), otherwise the legacy_version of its ServerHello (0x0303 for TLS 1.2). It is 0 when there is no hello.</summary>
    public ushort Version { get; init; }

    /// <summary>Gets the cipher suite of the hello. It is 0 when there is no hello.</summary>
    public ushort CipherSuite { get; init; }

    /// <summary>Gets the group that the server selected (HelloRetryRequest) or answered (TLS 1.3 ServerHello). It is <see langword="null"/> for TLS 1.2 and when a HelloRetryRequest names none.</summary>
    public ushort? Group { get; init; }

    /// <summary>Gets the alert description of an <see cref="TlsProbeKind.Alert"/>.</summary>
    public byte? AlertDescription { get; init; }

    /// <summary>Gets how a TLS 1.2 ServerHello establishes keys, from its cipher suite.</summary>
    public TlsKeyExchange? KeyExchange { get; init; }

    /// <summary>Gets a value indicating whether the result says how the server establishes keys: a group, or the key exchange of a TLS 1.2 suite.</summary>
    public bool HasKeyExchange => Group is not null || KeyExchange is not null;

    /// <summary>Gets a value indicating whether the probe got no answer from the server at all (it could not connect, or the connection timed out). Such a host is not probed again.</summary>
    public bool IsConnectionFailure => Kind is TlsProbeKind.Timeout or TlsProbeKind.Refused or TlsProbeKind.NameNotResolved or TlsProbeKind.Unreachable or TlsProbeKind.AddressNotAllowed;

    /// <summary>Gets the word that stands for the result in the properties of an asset: <c>hrr</c>, <c>serverhello</c>, <c>alert:40</c>, <c>closed</c>, <c>malformed</c>, <c>timeout</c>, <c>refused</c>, <c>dns</c>, <c>unreachable</c> or <c>blocked</c>.</summary>
    public string Word => Kind switch
    {
        TlsProbeKind.HelloRetryRequest => "hrr",
        TlsProbeKind.ServerHello => "serverhello",
        TlsProbeKind.Alert => "alert:" + (AlertDescription ?? 0).ToString(CultureInfo.InvariantCulture),
        TlsProbeKind.Closed => "closed",
        TlsProbeKind.Malformed => "malformed",
        TlsProbeKind.Timeout => "timeout",
        TlsProbeKind.Refused => "refused",
        TlsProbeKind.NameNotResolved => "dns",
        TlsProbeKind.Unreachable => "unreachable",
        _ => "blocked",
    };

    /// <summary>Gets the name of the TLS version: <c>TLS 1.3</c>, <c>TLS 1.2</c>, <c>TLS 1.1</c>, <c>TLS 1.0</c> or <c>SSL 3.0</c>; <see langword="null"/> when there is no hello.</summary>
    public string? VersionName => Version switch
    {
        0x0304 => "TLS 1.3",
        0x0303 => "TLS 1.2",
        0x0302 => "TLS 1.1",
        0x0301 => "TLS 1.0",
        0x0300 => "SSL 3.0",
        _ => null,
    };

    /// <summary>Creates the result for a failure of the connection or of the wait for the reply.</summary>
    /// <param name="kind">The kind.</param>
    /// <returns>The result.</returns>
    public static TlsProbeResult Of(TlsProbeKind kind) => new() { Kind = kind };
}

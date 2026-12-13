// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

namespace QDay.Azure.Internal.Tls;

/// <summary>Which groups a probe offers in its ClientHello.</summary>
internal enum TlsOffer
{
    /// <summary>Only the hybrid post-quantum groups. A server that answers with a group supports one; a server that answers with an alert supports none of them.</summary>
    PostQuantumOnly = 0,

    /// <summary>The hybrid post-quantum groups first, then the classical ones. The group the server picks is the one it prefers when it may choose either.</summary>
    PostQuantumFirst = 1,
}

/// <summary>
/// The TLS named groups (supported_groups, RFC 8446 section 4.2.7; IANA registry "TLS Supported Groups") that a probe offers or may be told about, and their names. The hybrid code points are those of
/// RFC 10024 (draft-ietf-tls-ecdhe-mlkem): X25519MLKEM768 is 0x11EC, SecP256r1MLKEM768 is 0x11EB and SecP384r1MLKEM1024 is 0x11ED.
/// </summary>
internal static class TlsGroups
{
    public const ushort X25519MlKem768 = 0x11EC;
    public const ushort SecP256r1MlKem768 = 0x11EB;
    public const ushort SecP384r1MlKem1024 = 0x11ED;
    public const ushort X25519 = 0x001D;
    public const ushort X448 = 0x001E;
    public const ushort Secp256r1 = 0x0017;
    public const ushort Secp384r1 = 0x0018;
    public const ushort Secp521r1 = 0x0019;

    private static readonly ushort[] PostQuantum = [X25519MlKem768, SecP256r1MlKem768, SecP384r1MlKem1024];
    private static readonly ushort[] PostQuantumThenClassical = [X25519MlKem768, SecP256r1MlKem768, SecP384r1MlKem1024, X25519, Secp256r1, Secp384r1, X448, Secp521r1];

    /// <summary>Gets the groups of an offer, in the order of the ClientHello.</summary>
    /// <param name="offer">The offer.</param>
    /// <returns>The group code points. The array is shared: nobody changes it.</returns>
    public static ushort[] Offered(TlsOffer offer) => offer == TlsOffer.PostQuantumOnly ? PostQuantum : PostQuantumThenClassical;

    /// <summary>Checks whether a group is one of the hybrid post-quantum groups.</summary>
    /// <param name="group">The code point.</param>
    /// <returns><see langword="true"/> for a hybrid group.</returns>
    public static bool IsHybrid(ushort group) => group is X25519MlKem768 or SecP256r1MlKem768 or SecP384r1MlKem1024;

    /// <summary>Gets the name of a group that a probe offers: the hybrid names of the draft, and <c>x25519</c>, <c>secp256r1</c> and the like.</summary>
    /// <param name="group">The code point.</param>
    /// <returns>The name, or <see langword="null"/> for a group that is not offered.</returns>
    public static string? NameOf(ushort group) => group switch
    {
        X25519MlKem768 => "X25519MLKEM768",
        SecP256r1MlKem768 => "SecP256r1MLKEM768",
        SecP384r1MlKem1024 => "SecP384r1MLKEM1024",
        X25519 => "x25519",
        X448 => "x448",
        Secp256r1 => "secp256r1",
        Secp384r1 => "secp384r1",
        Secp521r1 => "secp521r1",
        _ => null,
    };
}

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using QDay.Azure.Internal.Tls;

namespace QDay.Azure.Tests;

public class TlsServerReplyTests
{
    [Theory]
    [InlineData(0x11EC)]
    [InlineData(0x11EB)]
    [InlineData(0x11ED)]
    [InlineData(0x001D)]
    [InlineData(0x0018)]
    public void A_HelloRetryRequest_names_the_group_the_server_selected(int group)
    {
        var result = TlsReplies.Parse(TlsReplies.HelloRetryRequest((ushort)group));

        Assert.Equal(TlsProbeKind.HelloRetryRequest, result.Kind);
        Assert.Equal(0x0304, result.Version);
        Assert.Equal((ushort)group, result.Group);
        Assert.True(result.HasKeyExchange);
    }

    [Fact]
    public void A_HelloRetryRequest_without_a_key_share_says_nothing_about_the_group()
    {
        var message = TlsReplies.ServerHello(0x0303, TlsReplies.HelloRetryRequestRandom, 0x1301, TlsReplies.SupportedVersions(0x0304));

        var result = TlsReplies.Parse(message);

        Assert.Equal(TlsProbeKind.HelloRetryRequest, result.Kind);
        Assert.Null(result.Group);
        Assert.False(result.HasKeyExchange);
    }

    [Fact]
    public void A_group_that_was_not_offered_is_not_believed()
    {
        // ffdhe2048 (0x0100) was never in the ClientHello.
        Assert.Equal(TlsProbeKind.Malformed, TlsReplies.Parse(TlsReplies.HelloRetryRequest(0x0100)).Kind);

        // A classical group answers a probe that offered only the hybrid groups: not allowed either.
        Assert.Equal(TlsProbeKind.Malformed, TlsReplies.Parse(TlsReplies.HelloRetryRequest(0x001D), TlsGroups.Offered(TlsOffer.PostQuantumOnly)).Kind);
    }

    [Fact]
    public void A_HelloRetryRequest_that_does_not_say_tls_13_or_whose_key_share_holds_a_key_is_malformed()
    {
        var withoutVersion = TlsReplies.ServerHello(0x0303, TlsReplies.HelloRetryRequestRandom, 0x1301, TlsReplies.RetryKeyShare(0x11EC));
        var withKey = TlsReplies.ServerHello(0x0303, TlsReplies.HelloRetryRequestRandom, 0x1301, TlsReplies.SupportedVersions(0x0304), TlsReplies.ServerKeyShare(0x11EC));

        Assert.Equal(TlsProbeKind.Malformed, TlsReplies.Parse(withoutVersion).Kind);
        Assert.Equal(TlsProbeKind.Malformed, TlsReplies.Parse(withKey).Kind);
    }

    [Theory]
    [InlineData(0xC02F, 1)]
    [InlineData(0x009E, 2)]
    [InlineData(0x009C, 3)]
    public void A_tls_12_ServerHello_says_how_its_cipher_suite_establishes_keys(int suite, int expected)
    {
        var result = TlsReplies.Parse(TlsReplies.Tls12ServerHello((ushort)suite));

        Assert.Equal(TlsProbeKind.ServerHello, result.Kind);
        Assert.Equal(0x0303, result.Version);
        Assert.Equal("TLS 1.2", result.VersionName);
        Assert.Equal((TlsKeyExchange)expected, result.KeyExchange);
        Assert.Null(result.Group);
    }

    [Fact]
    public void A_tls_12_cipher_suite_that_was_not_offered_is_malformed()
    {
        // TLS_RSA_WITH_NULL_SHA256
        Assert.Equal(TlsProbeKind.Malformed, TlsReplies.Parse(TlsReplies.Tls12ServerHello(0x003B)).Kind);
    }

    [Fact]
    public void A_tls_13_ServerHello_carries_the_group_of_its_key_share()
    {
        var result = TlsReplies.Parse(TlsReplies.Tls13ServerHello(0x11EC));

        Assert.Equal(TlsProbeKind.ServerHello, result.Kind);
        Assert.Equal(0x0304, result.Version);
        Assert.Equal(TlsGroups.X25519MlKem768, result.Group);
    }

    [Fact]
    public void A_tls_13_ServerHello_without_a_key_share_or_with_a_group_alone_is_malformed()
    {
        var withoutShare = TlsReplies.ServerHello(0x0303, new byte[32], 0x1301, TlsReplies.SupportedVersions(0x0304));
        var groupAlone = TlsReplies.ServerHello(0x0303, new byte[32], 0x1301, TlsReplies.SupportedVersions(0x0304), TlsReplies.RetryKeyShare(0x11EC));

        Assert.Equal(TlsProbeKind.Malformed, TlsReplies.Parse(withoutShare).Kind);
        Assert.Equal(TlsProbeKind.Malformed, TlsReplies.Parse(groupAlone).Kind);
    }

    [Fact]
    public void An_alert_gives_its_description()
    {
        var alert = TlsServerReply.Parse(21, TlsReplies.Alert(71).AsSpan(5), TlsGroups.Offered(TlsOffer.PostQuantumOnly));
        Assert.Equal(TlsProbeKind.Alert, alert.Kind);
        Assert.Equal((byte)71, alert.AlertDescription);
        Assert.Equal("alert:71", alert.Word);
    }

    [Theory]
    [InlineData(new byte[] { 2 })]
    [InlineData(new byte[] { 2, 40, 0 })]
    [InlineData(new byte[] { 3, 40 })]
    [InlineData(new byte[] { 0, 40 })]
    public void An_alert_that_is_not_one_level_and_one_description_is_malformed(byte[] fragment)
    {
        Assert.Equal(TlsProbeKind.Malformed, TlsServerReply.Parse(21, fragment, TlsGroups.Offered(TlsOffer.PostQuantumFirst)).Kind);
    }

    [Theory]
    [InlineData(23)]
    [InlineData(20)]
    [InlineData(0)]
    public void A_record_that_is_not_a_handshake_or_an_alert_is_refused_by_the_header(int type)
    {
        Assert.False(TlsServerReply.TryReadHeader([(byte)type, 3, 3, 0, 2], out _, out _));
    }

    [Theory]
    [InlineData(new byte[] { 0x48, 0x54, 0x54, 0x50, 0x2F })]
    [InlineData(new byte[] { 22, 3, 3, 0, 0 })]
    [InlineData(new byte[] { 22, 3, 3, 0x40, 0x01 })]
    [InlineData(new byte[] { 22, 0, 0, 0, 5 })]
    [InlineData(new byte[] { 22, 3, 3, 0 })]
    public void A_header_that_is_not_tls_empty_or_larger_than_16_kib_is_refused(byte[] header)
    {
        Assert.False(TlsServerReply.TryReadHeader(header, out _, out _));
    }

    [Fact]
    public void The_largest_record_that_tls_allows_is_accepted()
    {
        Assert.True(TlsServerReply.TryReadHeader([22, 3, 3, 0x40, 0x00], out var type, out var length));
        Assert.Equal((22, 16384), (type, length));
    }

    [Fact]
    public void A_message_that_is_not_a_ServerHello_or_does_not_fit_the_record_is_malformed()
    {
        var hello = TlsReplies.HelloRetryRequest(0x11EC);
        byte[] certificate = [11, 0, 0, 0];

        Assert.Equal(TlsProbeKind.Malformed, TlsReplies.Parse(certificate).Kind);
        Assert.Equal(TlsProbeKind.Malformed, TlsReplies.Parse(hello[..^1]).Kind);
        Assert.Equal(TlsProbeKind.Malformed, TlsReplies.Parse([]).Kind);
    }

    [Fact]
    public void Every_truncation_of_a_hello_is_malformed_and_never_throws()
    {
        foreach (var message in new[] { TlsReplies.HelloRetryRequest(0x11EC), TlsReplies.Tls13ServerHello(0x001D), TlsReplies.Tls12ServerHello(0xC02F) })
        {
            for (var length = 0; length < message.Length; length++)
            {
                Assert.Equal(TlsProbeKind.Malformed, TlsReplies.Parse(message[..length]).Kind);
            }
        }
    }

    [Fact]
    public void A_hello_with_a_field_that_is_not_allowed_is_malformed()
    {
        var good = TlsReplies.HelloRetryRequest(0x11EC);

        // legacy_session_id_echo longer than 32 bytes
        var longSession = (byte[])good.Clone();
        longSession[4 + 2 + 32] = 33;

        // compression method other than null
        var compression = (byte[])good.Clone();
        compression[4 + 2 + 32 + 1 + 32 + 2] = 1;

        // the same extension twice
        var twice = TlsReplies.ServerHello(0x0303, TlsReplies.HelloRetryRequestRandom, 0x1301, TlsReplies.SupportedVersions(0x0304), TlsReplies.RetryKeyShare(0x11EC), TlsReplies.RetryKeyShare(0x11EC));

        // an extension that is longer than the list that holds it
        var overrun = (byte[])good.Clone();
        overrun[^4] = 0xFF;

        Assert.Equal(TlsProbeKind.Malformed, TlsReplies.Parse(longSession).Kind);
        Assert.Equal(TlsProbeKind.Malformed, TlsReplies.Parse(compression).Kind);
        Assert.Equal(TlsProbeKind.Malformed, TlsReplies.Parse(twice).Kind);
        Assert.Equal(TlsProbeKind.Malformed, TlsReplies.Parse(overrun).Kind);
    }

    [Fact]
    public void Random_bytes_never_throw_and_are_never_taken_for_an_answer()
    {
        var random = new Random(20261212);
        var buffer = new byte[400];
        var groups = TlsGroups.Offered(TlsOffer.PostQuantumFirst);

        for (var i = 0; i < 3000; i++)
        {
            random.NextBytes(buffer);
            var length = random.Next(0, buffer.Length);

            var result = TlsServerReply.Parse((byte)(i % 2 == 0 ? 22 : 21), buffer.AsSpan(0, length), groups);

            Assert.NotEqual(TlsProbeKind.HelloRetryRequest, result.Kind);
        }
    }
}

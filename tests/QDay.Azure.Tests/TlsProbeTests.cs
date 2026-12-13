// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using QDay.Azure.Internal.Tls;

namespace QDay.Azure.Tests;

public class TlsProbeTests
{
    private const string Host = "app.example.net";

    private static Task<TlsProbeResult> RunAsync(ScriptedStream stream, TlsOffer offer = TlsOffer.PostQuantumFirst, TimeSpan? timeout = null, TimeProvider? time = null, CancellationToken? token = null) =>
        TlsProbe.RunAsync((_, _) => Task.FromResult<Stream>(stream), Host, offer, timeout ?? TimeSpan.FromSeconds(10), time ?? TimeProvider.System, token ?? TestContext.Current.CancellationToken);

    [Fact]
    public async Task One_ClientHello_is_written_and_nothing_else_and_the_connection_is_closed_after_the_reply()
    {
        var stream = new ScriptedStream(TlsReplies.HandshakeRecord(TlsReplies.HelloRetryRequest(0x11EC)));

        var result = await RunAsync(stream);

        Assert.Equal(TlsProbeKind.HelloRetryRequest, result.Kind);
        Assert.Equal(TlsGroups.X25519MlKem768, result.Group);
        var written = Assert.Single(stream.Writes);
        Assert.Equal(22, written[0]);
        Assert.Equal(1, written[5]);
        Assert.True(stream.IsDisposed);
    }

    [Fact]
    public async Task A_reply_that_arrives_one_byte_at_a_time_is_read()
    {
        var stream = new ScriptedStream(TlsReplies.HandshakeRecord(TlsReplies.Tls12ServerHello(0xC030)), chunk: 1);

        var result = await RunAsync(stream);

        Assert.Equal(TlsProbeKind.ServerHello, result.Kind);
        Assert.Equal(TlsKeyExchange.Ecdhe, result.KeyExchange);
    }

    [Fact]
    public async Task An_alert_is_a_result()
    {
        var result = await RunAsync(new ScriptedStream(TlsReplies.Alert(40)));

        Assert.Equal((TlsProbeKind.Alert, (byte?)40), (result.Kind, result.AlertDescription));
    }

    [Fact]
    public async Task Only_the_first_record_is_read_and_not_a_byte_of_what_follows()
    {
        var first = TlsReplies.HandshakeRecord(TlsReplies.HelloRetryRequest(0x11EC));
        var stream = new ScriptedStream([.. first, .. new byte[5000]]);

        await RunAsync(stream);

        Assert.Equal(first.Length, stream.BytesRead);
    }

    [Fact]
    public async Task A_header_that_announces_more_than_16_kib_is_malformed_and_its_fragment_is_not_read()
    {
        var stream = new ScriptedStream([22, 3, 3, 0x40, 0x01, .. new byte[20000]]);

        var result = await RunAsync(stream);

        Assert.Equal(TlsProbeKind.Malformed, result.Kind);
        Assert.Equal(5, stream.BytesRead);
    }

    [Fact]
    public async Task A_server_that_closes_without_a_byte_is_closed_and_one_that_stops_in_the_middle_is_malformed()
    {
        var record = TlsReplies.HandshakeRecord(TlsReplies.HelloRetryRequest(0x11EC));

        Assert.Equal(TlsProbeKind.Closed, (await RunAsync(new ScriptedStream([]))).Kind);
        Assert.Equal(TlsProbeKind.Malformed, (await RunAsync(new ScriptedStream(record[..3]))).Kind);
        Assert.Equal(TlsProbeKind.Malformed, (await RunAsync(new ScriptedStream(record[..^1]))).Kind);
    }

    [Fact]
    public async Task Something_that_is_not_tls_is_malformed()
    {
        var result = await RunAsync(new ScriptedStream("HTTP/1.1 400 Bad Request\r\n"u8.ToArray()));

        Assert.Equal(TlsProbeKind.Malformed, result.Kind);
    }

    [Theory]
    [InlineData(8)]
    [InlineData(7)]
    [InlineData(9)]
    [InlineData(10)]
    public async Task A_connection_that_cannot_be_made_is_a_result_and_not_an_exception(int code)
    {
        var kind = (TlsProbeKind)code;
        var result = await TlsProbe.RunAsync((_, _) => throw new TlsConnectException(kind), Host, TlsOffer.PostQuantumOnly, TimeSpan.FromSeconds(10), TimeProvider.System, TestContext.Current.CancellationToken);

        Assert.Equal(kind, result.Kind);
        Assert.True(result.IsConnectionFailure);
    }

    [Fact]
    public async Task A_reset_while_the_hello_is_written_is_closed()
    {
        var result = await TlsProbe.RunAsync((_, _) => throw new IOException("reset"), Host, TlsOffer.PostQuantumOnly, TimeSpan.FromSeconds(10), TimeProvider.System, TestContext.Current.CancellationToken);

        Assert.Equal(TlsProbeKind.Closed, result.Kind);
    }

    [Fact]
    public async Task A_server_that_never_answers_is_a_timeout_when_the_time_limit_passes()
    {
        var time = new FakeTimeProvider();
        var stream = new ScriptedStream([], hang: true);

        var probe = RunAsync(stream, timeout: TimeSpan.FromSeconds(10), time: time);
        await stream.Waiting.Task.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        Assert.False(probe.IsCompleted);
        time.Advance(TimeSpan.FromSeconds(10));

        Assert.Equal(TlsProbeKind.Timeout, (await probe).Kind);
        Assert.True(stream.IsDisposed);
    }

    [Fact]
    public async Task A_caller_that_cancels_gets_the_cancellation_and_not_a_timeout()
    {
        using var source = new CancellationTokenSource();
        var stream = new ScriptedStream([], hang: true);

        var probe = RunAsync(stream, token: source.Token);
        await stream.Waiting.Task.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        await source.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => probe);
    }

    [Theory]
    [InlineData("127.0.0.1", false)]
    [InlineData("::1", false)]
    [InlineData("::ffff:127.0.0.1", false)]
    [InlineData("0.0.0.0", false)]
    [InlineData("169.254.169.254", false)]
    [InlineData("fe80::1", false)]
    [InlineData("224.0.0.1", false)]
    [InlineData("ff02::1", false)]
    [InlineData("255.255.255.255", false)]
    [InlineData("240.0.0.1", false)]
    [InlineData("0.1.2.3", false)]
    [InlineData("168.63.129.16", false)]
    [InlineData("fec0::1", false)]
    [InlineData("::", false)]
    [InlineData("::127.0.0.1", false)]
    [InlineData("::10.0.0.1", true)]
    [InlineData("::ffff:169.254.169.254", false)]
    [InlineData("::ffff:0:127.0.0.1", false)]
    [InlineData("::ffff:0:203.0.113.5", true)]
    [InlineData("64:ff9b::7f00:1", false)]
    [InlineData("64:ff9b::a9fe:a9fe", false)]
    [InlineData("64:ff9b::a83f:8110", false)]
    [InlineData("64:ff9b::cb00:7105", true)]
    [InlineData("2002:7f00:1::1", false)]
    [InlineData("2002:a9fe:a9fe::", false)]
    [InlineData("2002:a83f:8110::1", false)]
    [InlineData("2002:cb00:7105::1", true)]
    [InlineData("10.0.0.4", true)]
    [InlineData("172.16.5.5", true)]
    [InlineData("192.168.1.1", true)]
    [InlineData("100.64.0.1", true)]
    [InlineData("fd00::1", true)]
    [InlineData("203.0.113.5", true)]
    [InlineData("2001:db8::1", true)]
    public void The_connector_refuses_addresses_of_the_machine_itself_and_of_the_link_and_judges_an_embedded_ipv4_address_by_itself(string address, bool allowed)
    {
        Assert.Equal(allowed, TlsConnector.IsAllowed(System.Net.IPAddress.Parse(address)));
    }

    private static readonly string[] ResolvedAddresses = ["2001:db8::1", "203.0.113.5", "127.0.0.1", "2001:db8::1", "203.0.113.6", "fe80::1", "::ffff:203.0.113.7", "203.0.113.5"];

    [Fact]
    public void The_connector_tries_the_ipv4_addresses_first_and_leaves_out_what_it_refuses_and_repeats()
    {
        var resolved = ResolvedAddresses.Select(System.Net.IPAddress.Parse);

        Assert.Equal(["203.0.113.5", "203.0.113.6", "2001:db8::1", "::ffff:203.0.113.7"], TlsConnector.Order(resolved).Select(address => address.ToString()));
    }

    [Fact]
    public void One_connection_attempt_is_shorter_than_the_probe_and_there_are_three_at_most()
    {
        Assert.True(TlsConnector.ConnectTimeout < TlsProbe.DefaultTimeout);
        Assert.Equal((TimeSpan.FromSeconds(5), 3), (TlsConnector.ConnectTimeout, TlsConnector.MaxAttempts));
    }
}

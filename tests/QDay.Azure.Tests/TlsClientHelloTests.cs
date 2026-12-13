// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Text;

using QDay.Azure.Internal.Tls;

namespace QDay.Azure.Tests;

public class TlsClientHelloTests
{
    private static readonly byte[] Random = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];
    private static readonly byte[] SessionId = [.. Enumerable.Range(101, 32).Select(i => (byte)i)];

    private static byte[] Build(string host = "app.example.net", TlsOffer offer = TlsOffer.PostQuantumFirst) => TlsClientHello.Build(host, offer, Random, SessionId);

    private static ushort U16(byte[] data, int at) => (ushort)((data[at] << 8) | data[at + 1]);

    // The extensions of the ClientHello by type, found with a reader that does not share code with the builder.
    private static Dictionary<ushort, byte[]> Extensions(byte[] record)
    {
        // record header (5) + handshake header (4) + version (2) + random (32) + session id (1 + 32) = 76
        var at = 76;
        at += 2 + U16(record, at);
        at += 2;
        var end = at + 2 + U16(record, at);
        at += 2;

        var found = new Dictionary<ushort, byte[]>();
        while (at < end)
        {
            var length = U16(record, at + 2);
            found.Add(U16(record, at), record[(at + 4)..(at + 4 + length)]);
            at += 4 + length;
        }

        Assert.Equal(end, at);
        Assert.Equal(record.Length, end);
        return found;
    }

    [Fact]
    public void The_record_is_one_handshake_record_that_holds_one_ClientHello_and_every_length_is_right()
    {
        var record = Build();

        Assert.Equal(22, record[0]);
        Assert.Equal(0x0301, U16(record, 1));
        Assert.Equal(record.Length - 5, U16(record, 3));
        Assert.Equal(1, record[5]);
        Assert.Equal(record.Length - 9, (record[6] << 16) | (record[7] << 8) | record[8]);
        Assert.Equal(0x0303, U16(record, 9));
        Assert.Equal(Random, record[11..43]);
        Assert.Equal(32, record[43]);
        Assert.Equal(SessionId, record[44..76]);
    }

    [Fact]
    public void The_cipher_suites_are_the_three_of_tls_13_then_tls_12_suites_and_the_only_compression_is_null()
    {
        var record = Build();

        var length = U16(record, 76);
        var suites = Enumerable.Range(0, length / 2).Select(i => U16(record, 78 + (2 * i))).ToArray();

        Assert.Equal(TlsCipherSuites.Count, suites.Length);
        Assert.Equal([0x1301, 0x1302, 0x1303], suites[..3].Select(suite => (int)suite));
        Assert.All(suites[3..], suite => Assert.True(TlsCipherSuites.TryGetKeyExchange(suite, out _)));
        Assert.Equal([1, 0], record[(78 + length)..(80 + length)]);
    }

    [Fact]
    public void The_key_share_is_empty_so_that_no_key_is_generated_and_a_tls_13_server_must_name_its_group()
    {
        var extensions = Extensions(Build());

        Assert.Equal([0, 0], extensions[51]);
    }

    [Fact]
    public void The_server_name_is_the_host_and_the_versions_are_tls_13_and_tls_12()
    {
        var extensions = Extensions(Build("app.example.net"));

        // list length, name type 0, name length, name
        var name = Encoding.ASCII.GetBytes("app.example.net");
        Assert.Equal([.. new byte[] { 0, (byte)(name.Length + 3), 0, 0, (byte)name.Length }, .. name], extensions[0]);
        Assert.Equal([4, 3, 4, 3, 3], extensions[43]);
    }

    [Theory]
    [InlineData(0, new int[] { 0x11EC, 0x11EB, 0x11ED })]
    [InlineData(1, new int[] { 0x11EC, 0x11EB, 0x11ED, 0x001D, 0x0017, 0x0018, 0x001E, 0x0019 })]
    public void The_groups_are_the_offer(int offer, int[] expected)
    {
        var groups = Extensions(Build(offer: (TlsOffer)offer))[10];

        Assert.Equal(groups.Length - 2, U16(groups, 0));
        Assert.Equal(expected, Enumerable.Range(0, (groups.Length - 2) / 2).Select(i => (int)U16(groups, 2 + (2 * i))));
    }

    [Fact]
    public void The_signature_algorithms_include_the_ones_a_tls_13_server_needs_to_pick_a_certificate()
    {
        var signatures = Extensions(Build())[13];

        var schemes = Enumerable.Range(0, (signatures.Length - 2) / 2).Select(i => (int)U16(signatures, 2 + (2 * i))).ToArray();
        Assert.Equal(signatures.Length - 2, U16(signatures, 0));
        Assert.Contains(0x0804, schemes);
        Assert.Contains(0x0403, schemes);
    }

    [Fact]
    public void The_longest_host_name_fits()
    {
        var host = string.Join('.', new string('a', 63), new string('b', 63), new string('c', 63), new string('d', 61));
        Assert.Equal(253, host.Length);

        var record = Build(host);

        Assert.Equal(record.Length - 5, U16(record, 3));
        _ = Extensions(record);
    }

    [Theory]
    [InlineData("")]
    [InlineData("héllo.example.net")]
    public void A_host_that_is_empty_or_not_ascii_is_refused(string host)
    {
        Assert.Throws<ArgumentException>(() => Build(host));
    }

    [Fact]
    public void A_host_of_more_than_253_characters_and_values_of_the_wrong_size_are_refused()
    {
        Assert.Throws<ArgumentException>(() => Build(new string('a', 254)));
        Assert.Throws<ArgumentException>(() => TlsClientHello.Build("a.example.net", TlsOffer.PostQuantumOnly, new byte[31], SessionId));
        Assert.Throws<ArgumentException>(() => TlsClientHello.Build("a.example.net", TlsOffer.PostQuantumOnly, Random, new byte[33]));
    }
}

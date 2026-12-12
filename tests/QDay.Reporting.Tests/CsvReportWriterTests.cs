// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Text;

using QDay.Core.Model;

using static QDay.Reporting.Tests.CsvTestSupport;

namespace QDay.Reporting.Tests;

public class CsvReportWriterTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static readonly int[] EmptyForMissingAsset = [5, 6, .. Enumerable.Range(12, 14).Where(i => i != 14)];

    [Fact]
    public void Format_and_file_name()
    {
        var writer = new CsvReportWriter();
        Assert.Equal("csv", writer.Format);
        Assert.Equal("qday-report.csv", writer.DefaultFileName);
    }

    [Fact]
    public async Task Empty_result_gives_the_header_row_only()
    {
        var rows = await WriteRowsAsync(Result());

        var row = Assert.Single(rows);
        Assert.Equal(ExpectedHeader, row);
        Assert.Equal(31, ExpectedHeader.Length);
    }

    [Fact]
    public async Task Two_findings_one_skipped_and_one_unresolved_give_four_rows_with_every_column()
    {
        var asset = Asset("a1", "my cert", Certificate(subject: "CN=a1"));
        var result = Result(
            assets: [asset],
            findings: [Finding("a1", "QDAY1001", 80), Finding("a1", "QDAY1002", 7, "Second")],
            skipped: [Skipped()],
            unresolved: [Unresolved()]);

        var rows = await WriteRowsAsync(result);

        Assert.Equal(5, rows.Count);
        Assert.All(rows, r => Assert.Equal(31, r.Length));

        Assert.Equal(
            [
                "finding", "High", "80", "QDAY1001", "Title", "my cert", "Certificate", "RSA-2048", "PublicKey", "Vulnerable",
                "Authentication", "CustomerControlled", "azure", "Microsoft.KeyVault/vaults/certificates", "/res/a1", "/res/vault",
                "tenant-1", "scope-1", "westeurope", "CN=a1", "CN=issuer", "2025-01-02T03:04:05Z", "2035-06-07T08:09:10Z", "true",
                "AABB", "", "", "QDAY1001/a1", "", "", "",
            ],
            rows[1]);

        Assert.Equal("finding", rows[2][0]);
        Assert.Equal("7", rows[2][2]);
        Assert.Equal("QDAY1002", rows[2][3]);
        Assert.Equal("Second", rows[2][4]);
        Assert.Equal("QDAY1002/a1", rows[2][27]);

        Assert.Equal(
            [
                "skipped", "", "", "", "", "", "", "", "", "", "", "", "azure", "Microsoft.KeyVault/vaults", "/skipped/1", "", "", "", "",
                "", "", "", "", "", "", "Forbidden", "AuthorizationFailed", "", "", "", "",
            ],
            rows[3]);

        Assert.Equal(
            [
                "unresolved", "", "", "", "", "", "", "", "", "", "", "", "azure", "subscription", "sub-1", "", "", "", "",
                "", "", "", "", "", "", "NotFound", "SubscriptionNotFound", "", "", "", "",
            ],
            rows[4]);
    }

    [Fact]
    public async Task Rows_are_ordered_findings_then_skipped_then_unresolved()
    {
        var result = Result(
            findings: [Finding("z", "QDAY1009"), Finding("a", "QDAY1001")],
            skipped: [Skipped("/s/2"), Skipped("/s/1")],
            unresolved: [Unresolved()]);

        var rows = await WriteRowsAsync(result);

        Assert.Equal(["QDAY1009", "QDAY1001"], rows.Skip(1).Take(2).Select(r => r[3]));
        Assert.Equal(["/s/2", "/s/1"], rows.Skip(3).Take(2).Select(r => r[14]));
        Assert.Equal(["finding", "finding", "skipped", "skipped", "unresolved"], rows.Skip(1).Select(r => r[0]));
    }

    [Fact]
    public async Task A_finding_whose_asset_is_missing_keeps_only_the_asset_id()
    {
        var rows = await WriteRowsAsync(Result(findings: [Finding("ghost")]));

        var row = rows[1];
        Assert.Equal("ghost", row[14]);
        foreach (var index in EmptyForMissingAsset)
        {
            Assert.Equal("", row[index]);
        }

        Assert.Equal("RSA-2048", row[7]);
        Assert.Equal("QDAY1001/ghost", row[27]);
    }

    [Fact]
    public async Task An_asset_without_certificate_details_leaves_the_certificate_columns_empty()
    {
        var rows = await WriteRowsAsync(Result(assets: [Asset("k1", "key")], findings: [Finding("k1")]));

        var row = rows[1];
        Assert.Equal("key", row[5]);
        Assert.Equal("/res/k1", row[14]);
        Assert.Equal("westeurope", row[18]);
        for (var i = 19; i <= 24; i++)
        {
            Assert.Equal("", row[i]);
        }
    }

    [Fact]
    public async Task Null_values_are_empty_fields()
    {
        var rows = await WriteRowsAsync(Result(skipped: [Skipped(errorCode: null)]));

        Assert.Equal("", rows[1][26]);
    }

    [Fact]
    public async Task Bytes_have_no_byte_order_mark_and_every_line_ends_with_crlf()
    {
        var result = Result(
            assets: [Asset("a1", "multi\r\nline", Certificate())],
            findings: [Finding("a1")],
            skipped: [Skipped("/s")],
            unresolved: [Unresolved()]);

        var bytes = await WriteBytesAsync(result);

        Assert.False(bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF, "UTF-8 byte order mark");
        Assert.False(bytes.Length >= 2 && ((bytes[0] == 0xFE && bytes[1] == 0xFF) || (bytes[0] == 0xFF && bytes[1] == 0xFE)), "UTF-16 byte order mark");
        Assert.Equal((byte)'r', bytes[0]);
        Assert.Equal((byte)'\n', bytes[^1]);
        Assert.Equal((byte)'\r', bytes[^2]);

        // The parser rejects a bare LF or CR outside a quoted field and a missing final CR LF.
        var rows = Parse(Encoding.UTF8.GetString(bytes));
        Assert.Equal(4, rows.Count);

        // On the raw bytes: every LF, inside a quoted field or not, follows a CR.
        for (var i = 0; i < bytes.Length; i++)
        {
            if (bytes[i] == (byte)'\n')
            {
                Assert.Equal((byte)'\r', bytes[i - 1]);
            }
        }
    }

    [Fact]
    public async Task Last_row_also_ends_with_crlf()
    {
        var bytes = await WriteBytesAsync(Result());

        Assert.EndsWith("\r\n", Encoding.UTF8.GetString(bytes), StringComparison.Ordinal);
        Assert.Equal(2, bytes.Count(b => b is (byte)'\r' or (byte)'\n'));
    }

    [Fact]
    public async Task Non_ascii_text_round_trips_as_utf8()
    {
        const string Subject = "CN=Müller 日本語, O=Ünï";
        var result = Result(assets: [Asset("a1", "名前", Certificate(Subject))], findings: [Finding("a1")]);

        var bytes = await WriteBytesAsync(result);
        var rows = Parse(new UTF8Encoding(false, true).GetString(bytes));

        Assert.Equal(Subject, rows[1][19]);
        Assert.Equal("名前", rows[1][5]);
        Assert.NotEqual(-1, IndexOf(bytes, [0xC3, 0xBC]));
    }

    private static int IndexOf(byte[] data, byte[] pattern) => data.AsSpan().IndexOf(pattern);

    [Fact]
    public async Task Dates_with_an_offset_are_written_in_utc()
    {
        var notBefore = new DateTimeOffset(2025, 1, 1, 0, 30, 0, TimeSpan.FromHours(5.5));
        var notAfter = new DateTimeOffset(2030, 12, 31, 23, 0, 0, TimeSpan.FromHours(-8));
        var result = Result(assets: [Asset("a1", certificate: Certificate(notBefore: notBefore, notAfter: notAfter))], findings: [Finding("a1")]);

        var rows = await WriteRowsAsync(result);

        Assert.Equal("2024-12-31T19:00:00Z", rows[1][21]);
        Assert.Equal("2031-01-01T07:00:00Z", rows[1][22]);
    }

    [Theory]
    [InlineData("tr-TR")]
    [InlineData("de-DE")]
    [InlineData("ar-SA")]
    public async Task Bytes_are_the_same_under_every_culture(string culture)
    {
        var result = Result(
            assets: [Asset("i", "ILLEGAL İ ı", Certificate())],
            findings: [Finding("i", "QDAY1001", 1234)],
            skipped: [Skipped()]);

        var expected = await WriteBytesAsync(result);
        byte[] actual;
        using (Culture(culture))
        {
            actual = await WriteBytesAsync(result);
        }

        Assert.Equal(expected, actual);
        Assert.Contains("2025-01-02T03:04:05Z", Encoding.UTF8.GetString(actual), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_large_result_is_written_in_more_than_one_write()
    {
        var assets = new List<CryptoAsset>();
        var findings = new List<Finding>();
        for (var i = 0; i < 20_000; i++)
        {
            var id = "asset-" + i;
            assets.Add(Asset(id, "name " + i, Certificate()));
            findings.Add(Finding(id));
        }

        await using var stream = new RecordingStream();
        await new CsvReportWriter().WriteAsync(Report(Result(assets, findings)), stream, Ct);

        Assert.True(stream.WriteCalls > 10, $"Expected many writes, saw {stream.WriteCalls}.");
        Assert.True(stream.Bytes.Length > 1_000_000);
        Assert.Equal(20_001, Parse(Encoding.UTF8.GetString(stream.Bytes)).Count);
    }

    [Fact]
    public async Task The_stream_is_flushed_left_open_and_never_sought()
    {
        await using var stream = new RecordingStream();

        await new CsvReportWriter().WriteAsync(Report(Result(findings: [Finding("a")])), stream, Ct);

        Assert.False(stream.Disposed);
        Assert.True(stream.CanWrite);
        Assert.True(stream.WriteCalls > 0);
        Assert.True(stream.FlushesAfterLastWrite > 0, "The last write was not flushed.");
        Assert.False(stream.SeekAttempted);
    }

    [Fact]
    public async Task A_memory_stream_can_still_be_used_after_writing()
    {
        using var stream = new MemoryStream();

        await new CsvReportWriter().WriteAsync(Report(Result()), stream, Ct);

        Assert.True(stream.CanWrite);
        stream.WriteByte(1);
        Assert.True(stream.Length > 0);
    }

    [Fact]
    public async Task A_cancelled_token_throws()
    {
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        using var stream = new MemoryStream();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            new CsvReportWriter().WriteAsync(Report(Result(findings: [Finding("a")])), stream, cts.Token));
    }

    [Fact]
    public async Task Cancellation_during_the_write_stops_it()
    {
        using var cts = new CancellationTokenSource();
        var findings = Enumerable.Range(0, 5000).Select(i => Finding("a" + i)).ToList();
        var stream = new CancelOnWriteStream(cts);

        await Assert.ThrowsAsync<OperationCanceledException>(() =>
            new CsvReportWriter().WriteAsync(Report(Result(findings: findings)), stream, cts.Token));
        Assert.True(stream.Writes < 100, "The write went on after cancellation.");
    }

    [Fact]
    public async Task Null_arguments_throw()
    {
        using var stream = new MemoryStream();
        var writer = new CsvReportWriter();

        await Assert.ThrowsAsync<ArgumentNullException>(() => writer.WriteAsync(null!, stream, Ct));
        await Assert.ThrowsAsync<ArgumentNullException>(() => writer.WriteAsync(Report(Result()), null!, Ct));
    }

    private sealed class CancelOnWriteStream(CancellationTokenSource source) : Stream
    {
        public int Writes { get; private set; }

        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count)
        {
            Writes++;
            source.Cancel();
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Writes++;
            source.Cancel();
            return ValueTask.CompletedTask;
        }
    }
}

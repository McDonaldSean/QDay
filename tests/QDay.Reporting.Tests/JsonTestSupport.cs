// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Text;
using System.Text.Json;

using QDay.Core.Algorithms;
using QDay.Core.Model;
using QDay.Core.Scoring;

using static QDay.Reporting.Tests.CsvTestSupport;

namespace QDay.Reporting.Tests;

/// <summary>Helpers for the tests of the JSON writers: write a report to bytes, check the bytes and the shape of the document, and parse it.</summary>
internal static class JsonTestSupport
{
    public static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>Writes a report and returns the bytes after the same checks as <see cref="WriteAndParseAsync"/>: ASCII, one line feed at the end, a document that parses and has the shape of its format.</summary>
    public static async Task<byte[]> WriteBytesAsync(ReportWriter writer, ScanReport report)
    {
        var bytes = await WriteRawAsync(writer, report);
        using var document = Parse(writer, bytes);
        return bytes;
    }

    private static async Task<byte[]> WriteRawAsync(ReportWriter writer, ScanReport report)
    {
        using var stream = new MemoryStream();
        await writer.WriteAsync(report, stream, Ct);
        return stream.ToArray();
    }

    /// <summary>
    /// Writes a report, checks the bytes (ASCII only, no byte order mark, no carriage return, one line feed at the end), parses the
    /// document and checks its shape. Every test that writes a document goes through here or through <see cref="WriteBytesAsync"/>.
    /// </summary>
    public static async Task<JsonDocument> WriteAndParseAsync(ReportWriter writer, ScanReport report) =>
        Parse(writer, await WriteRawAsync(writer, report));

    public static JsonDocument Parse(ReportWriter writer, byte[] bytes)
    {
        AssertBytes(bytes);
        JsonShape.NoDuplicateNames(bytes);
        var document = JsonDocument.Parse(bytes);
        Assert.Equal(JsonValueKind.Object, document.RootElement.ValueKind);
        switch (writer)
        {
            case SarifReportWriter:
                SarifShapeChecker.Verify(document.RootElement);
                break;
            case CycloneDxReportWriter:
                CycloneDxShapeChecker.Verify(document.RootElement);
                break;
            default:
                Assert.Fail("There is no shape checker for " + writer.GetType().Name);
                break;
        }

        return document;
    }

    public static void AssertBytes(byte[] bytes)
    {
        Assert.False(bytes.AsSpan().StartsWith(Encoding.UTF8.GetPreamble()), "byte order mark");
        Assert.All(bytes, b => Assert.True(b < 0x80, "a byte of 0x80 or more"));
        Assert.DoesNotContain((byte)'\r', bytes);
        Assert.Equal((byte)'\n', bytes[^1]);
        Assert.NotEqual((byte)'\n', bytes[^2]);
    }

    public static string Text(byte[] bytes) => Encoding.UTF8.GetString(bytes);

    /// <summary>Replaces what a JSON writer cannot write: an unpaired surrogate becomes U+FFFD, as it does in the file.</summary>
    public static string Expected(string value) => new UTF8Encoding(false, false).GetString(new UTF8Encoding(false, false).GetBytes(value));

    public static ScanScope Scope(string id = "/subscriptions/1", string? displayName = "Production") => new()
    {
        ProviderName = "azure",
        Kind = "subscription",
        Id = id,
        DisplayName = displayName,
    };

    public static ScopeOutcome Outcome(ScopeStatus status = ScopeStatus.Completed, ScanScope? scope = null, string? errorCode = null) => new()
    {
        Scope = scope ?? Scope(),
        AnalyzerId = "azure.keyvault.certificates",
        Status = status,
        ResourcesExamined = 12,
        ResourcesSkipped = 1,
        AssetsFound = 2,
        ErrorCode = errorCode,
    };

    /// <summary>
    /// The small fixed report: two findings (the rule of the first is in the catalog and its asset is found with certificate details; the
    /// rule of the second is QDAY1009 and its asset is missing), one skipped resource with an error code, one unresolved target
    /// without, one failed scope, status Partial.
    /// </summary>
    public static ScanReport FixedReport()
    {
        var certificate = new CertificateDetails
        {
            Subject = "CN=web.example.test",
            Issuer = "CN=Example Issuing CA",
            SerialNumber = "0A1B2C",
            Sha256Thumbprint = new string('A', 64),
            Sha1Thumbprint = new string('B', 40),
            NotBefore = new DateTimeOffset(2026, 3, 4, 0, 0, 0, TimeSpan.Zero),
            NotAfter = new DateTimeOffset(2031, 3, 4, 0, 0, 0, TimeSpan.Zero),
            IsCertificateAuthority = false,
            IsSelfIssued = false,
        };
        var asset = new CryptoAsset
        {
            Id = "a1",
            Kind = CryptoAssetKind.Certificate,
            Name = "web-cert",
            Location = new AssetLocation
            {
                ProviderId = "azure",
                ResourceId = "/subscriptions/1/vaults/kv/certificates/web-cert",
                ResourceType = "Microsoft.KeyVault/vaults/certificates",
                AccountId = "tenant-1",
                ScopeId = "/subscriptions/1",
                ParentResourceId = "/subscriptions/1/vaults/kv",
                Region = "westus",
            },
            Algorithms =
            [
                new AlgorithmUse { Algorithm = AlgorithmCatalog.Rsa(2048), Role = AlgorithmRole.PublicKey },
                new AlgorithmUse { Algorithm = AlgorithmCatalog.FromSignatureOid("1.2.840.113549.1.1.11"), Role = AlgorithmRole.Signature },
            ],
            Certificate = certificate,
            Properties = new Dictionary<string, string> { ["vault"] = "kv", ["enabled"] = "true" },
        };
        var first = Finding("a1", "QDAY1001", 65, "Quantum-vulnerable certificate key: web-cert") with
        {
            Priority = FindingPriority.High,
            Description = "The certificate 'web-cert' uses RSA-2048 as its public key.",
            Factors =
            [
                new ScoreFactor { Name = "VulnerableAlgorithm", Points = 40, Reason = "RSA-2048 can be broken." },
                new ScoreFactor { Name = "AuthenticationExposure", Points = 10, Reason = "A certificate proves identity." },
            ],
        };
        var second = Finding("ghost", "QDAY1009", 10, "Other rule") with
        {
            Priority = FindingPriority.Low,
            Description = "The asset is not in the result.",
            Exposure = ExposureType.Unknown,
            Remediability = Remediability.Unknown,
        };
        var result = Result(
            [asset],
            [first, second],
            [Skipped("/subscriptions/1/vaults/locked", "Forbidden")],
            [Unresolved() with { ErrorCode = null }]) with
        {
            Status = ScanStatus.Partial,
            StartedAt = new DateTimeOffset(2026, 12, 10, 8, 15, 30, TimeSpan.Zero),
            CompletedAt = new DateTimeOffset(2026, 12, 10, 8, 16, 45, TimeSpan.Zero),
            Scopes = [Outcome(ScopeStatus.Failed, errorCode: "TimeoutException")],
        };
        return new ScanReport(result, "0.1.0");
    }

    public static ScanReport LargeReport(int count) => Report(Result(
        [.. Enumerable.Range(0, count).Select(i => Asset("a" + i))],
        [.. Enumerable.Range(0, count).Select(i => Finding("a" + i))]));

    /// <summary>A report with a priority outside the enum, a negative score and negative counts.</summary>
    public static ScanReport NegativeNumbersReport()
    {
        var finding = Finding("a", score: -5) with { Priority = (FindingPriority)(-1), Safety = (QuantumSafety)(-3), Factors = [new ScoreFactor { Name = "Expired", Points = -30, Reason = "r" }] };
        var outcome = Outcome(ScopeStatus.Failed, errorCode: "x") with { ResourcesExamined = -3, ResourcesSkipped = -4, AssetsFound = -1234567 };
        var result = Result([Asset("a", certificate: Certificate())], [finding], [Skipped() with { Reason = (SkipReason)(-9) }], [Unresolved() with { Reason = (SkipReason)(-8) }]) with
        {
            Status = (ScanStatus)(-7),
            Scopes = [outcome],
            Weights = ScoringWeights.Default with { Expired = -30, HorizonYear = -2030 },
        };
        return Report(result);
    }

    /// <summary>A stream that cannot seek and records nothing: every write and every flush throws a new exception.</summary>
    public sealed class ThrowingStream : FaultyStream
    {
        public List<Exception> Thrown { get; } = [];

        public override Task FlushAsync(CancellationToken cancellationToken) => Task.FromException(Next());

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromException(Next());

        private InvalidOperationException Next()
        {
            var exception = new InvalidOperationException("failure " + (Thrown.Count + 1));
            Thrown.Add(exception);
            return exception;
        }
    }

    /// <summary>A stream that cancels a token source in its n-th write and counts writes and flushes. A flush can be made to never complete.</summary>
    public sealed class CancelOnWriteStream(CancellationTokenSource source, int cancelOnWrite = 2) : FaultyStream
    {
        public int WriteCalls { get; private set; }

        public int FlushCalls { get; private set; }

        public bool FlushNeverCompletes { get; init; }

        public override Task FlushAsync(CancellationToken cancellationToken)
        {
            FlushCalls++;
            return FlushNeverCompletes ? new TaskCompletionSource().Task : Task.CompletedTask;
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            WriteCalls++;
            if (WriteCalls == cancelOnWrite)
            {
                source.Cancel();
            }

            return ValueTask.CompletedTask;
        }
    }

    /// <summary>A stream whose write, or whose flush, waits until the token it was given is cancelled. It says when it was entered.</summary>
    public sealed class BlockingStream(bool blockFlush = false) : FaultyStream
    {
        public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public int FlushCalls { get; private set; }

        public override async Task FlushAsync(CancellationToken cancellationToken)
        {
            FlushCalls++;
            if (blockFlush)
            {
                Entered.TrySetResult();
                await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false);
            }
        }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (!blockFlush)
            {
                Entered.TrySetResult();
                await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    /// <summary>A write-only stream that cannot seek: its length and position throw.</summary>
    public abstract class FaultyStream : Stream
    {
        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Flush() => FlushAsync(CancellationToken.None).GetAwaiter().GetResult();

        public override void Write(byte[] buffer, int offset, int count) =>
            WriteAsync(buffer.AsMemory(offset, count), CancellationToken.None).AsTask().GetAwaiter().GetResult();
    }
}

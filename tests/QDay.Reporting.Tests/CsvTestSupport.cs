// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Text;

using QDay.Core.Algorithms;
using QDay.Core.Model;
using QDay.Core.Scoring;

namespace QDay.Reporting.Tests;

internal static class CsvTestSupport
{
    public static readonly string[] ExpectedHeader =
    [
        "record", "priority", "score", "rule_id", "title", "asset_name", "asset_kind", "algorithm", "algorithm_role",
        "quantum_safety", "exposure", "remediability", "provider", "resource_type", "resource_id", "parent_resource_id",
        "account_id", "scope_id", "region", "subject", "issuer", "not_before", "not_after", "is_ca", "sha256_thumbprint",
        "reason", "error_code", "finding_id",
    ];

    public static ScanResult Result(
        IReadOnlyList<CryptoAsset>? assets = null,
        IReadOnlyList<Finding>? findings = null,
        IReadOnlyList<SkippedResource>? skipped = null,
        IReadOnlyList<UnresolvedTarget>? unresolved = null) => new()
        {
            Status = ScanStatus.Complete,
            StartedAt = new DateTimeOffset(2030, 1, 1, 0, 0, 0, TimeSpan.Zero),
            CompletedAt = new DateTimeOffset(2030, 1, 1, 0, 1, 0, TimeSpan.Zero),
            Assets = assets ?? [],
            Findings = findings ?? [],
            Skipped = skipped ?? [],
            Scopes = [],
            UnresolvedTargets = unresolved ?? [],
            Weights = ScoringWeights.Default,
        };

    public static ScanReport Report(ScanResult result) => new(result, "1.2.3");

    public static CertificateDetails Certificate(
        string subject = "CN=host",
        DateTimeOffset? notBefore = null,
        DateTimeOffset? notAfter = null) => new()
        {
            Subject = subject,
            Issuer = "CN=issuer",
            SerialNumber = "01",
            Sha256Thumbprint = "AABB",
            Sha1Thumbprint = "CC",
            NotBefore = notBefore ?? new DateTimeOffset(2025, 1, 2, 3, 4, 5, TimeSpan.Zero),
            NotAfter = notAfter ?? new DateTimeOffset(2035, 6, 7, 8, 9, 10, TimeSpan.Zero),
            IsCertificateAuthority = true,
            IsSelfIssued = false,
        };

    public static CryptoAsset Asset(string id, string name = "cert", CertificateDetails? certificate = null) => new()
    {
        Id = id,
        Kind = CryptoAssetKind.Certificate,
        Name = name,
        Location = new AssetLocation
        {
            ProviderId = "azure",
            ResourceId = "/res/" + id,
            ResourceType = "Microsoft.KeyVault/vaults/certificates",
            AccountId = "tenant-1",
            ScopeId = "scope-1",
            ParentResourceId = "/res/vault",
            Region = "westeurope",
        },
        Algorithms = [],
        Certificate = certificate,
    };

    public static Finding Finding(string assetId, string ruleId = "QDAY1001", int score = 80, string title = "Title") => new()
    {
        Id = ruleId + "/" + assetId,
        RuleId = ruleId,
        Title = title,
        Description = "description",
        AssetId = assetId,
        Algorithm = new AlgorithmUse { Algorithm = AlgorithmCatalog.Rsa(2048), Role = AlgorithmRole.PublicKey },
        Safety = QuantumSafety.Vulnerable,
        Exposure = ExposureType.Authentication,
        Remediability = Remediability.CustomerControlled,
        Score = score,
        Priority = FindingPriority.High,
        Factors = [],
    };

    public static SkippedResource Skipped(string resourceId = "/skipped/1", string? errorCode = "AuthorizationFailed") => new()
    {
        ProviderName = "azure",
        ResourceId = resourceId,
        ResourceType = "Microsoft.KeyVault/vaults",
        Reason = SkipReason.Forbidden,
        ErrorCode = errorCode,
    };

    public static UnresolvedTarget Unresolved() => new()
    {
        ProviderName = "azure",
        Kind = "subscription",
        Id = "sub-1",
        Reason = SkipReason.NotFound,
        ErrorCode = "SubscriptionNotFound",
    };

    public static async Task<byte[]> WriteBytesAsync(ScanResult result)
    {
        using var stream = new MemoryStream();
        await new CsvReportWriter().WriteAsync(Report(result), stream, TestContext.Current.CancellationToken);
        return stream.ToArray();
    }

    public static async Task<List<string[]>> WriteRowsAsync(ScanResult result) =>
        Parse(Encoding.UTF8.GetString(await WriteBytesAsync(result)));

    /// <summary>A small RFC 4180 reader: quoted fields may hold commas, quotes and line breaks; rows end with CR LF.</summary>
    public static List<string[]> Parse(string text)
    {
        var rows = new List<string[]>();
        var fields = new List<string>();
        var field = new StringBuilder();
        var inQuotes = false;
        var i = 0;
        while (i < text.Length)
        {
            var c = text[i];
            if (inQuotes)
            {
                if (c == '"' && i + 1 < text.Length && text[i + 1] == '"')
                {
                    field.Append('"');
                    i += 2;
                    continue;
                }

                if (c == '"')
                {
                    inQuotes = false;
                }
                else
                {
                    field.Append(c);
                }

                i++;
                continue;
            }

            if (c == '"' && field.Length == 0)
            {
                inQuotes = true;
            }
            else if (c == ',')
            {
                fields.Add(field.ToString());
                field.Clear();
            }
            else if (c == '\r' && i + 1 < text.Length && text[i + 1] == '\n')
            {
                fields.Add(field.ToString());
                field.Clear();
                rows.Add([.. fields]);
                fields.Clear();
                i++;
            }
            else if (c == '\n' || c == '\r')
            {
                throw new FormatException($"Bare line break at index {i} outside a quoted field.");
            }
            else
            {
                field.Append(c);
            }

            i++;
        }

        if (inQuotes || field.Length > 0 || fields.Count > 0)
        {
            throw new FormatException("The text does not end with CR LF or ends inside a quoted field.");
        }

        return rows;
    }

    /// <summary>Writes one skipped resource whose resource ID is the value, and reads that field back.</summary>
    public static async Task<(string Raw, string Parsed)> RoundTripAsync(string value)
    {
        var bytes = await WriteBytesAsync(Result(skipped: [Skipped(value)]));
        var text = Encoding.UTF8.GetString(bytes);
        var rows = Parse(text);
        Assert.Equal(2, rows.Count);
        Assert.Equal(28, rows[1].Length);

        // The raw field text: everything of the data row between "skipped,azure,<type>," and the next ",Forbidden".
        const string Prefix = "skipped,,,,,,,,,,,,azure,Microsoft.KeyVault/vaults,";
        var start = text.IndexOf(Prefix, StringComparison.Ordinal) + Prefix.Length;
        var end = text.LastIndexOf(",,,,,,,,,,,Forbidden,", StringComparison.Ordinal);
        return (text[start..end], rows[1][14]);
    }

    public static CultureScope Culture(string name) => new(name);

    public sealed class CultureScope : IDisposable
    {
        private readonly CultureInfo _previous = CultureInfo.CurrentCulture;

        public CultureScope(string name) => CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(name);

        public CultureScope(CultureInfo culture) => CultureInfo.CurrentCulture = culture;

        public void Dispose() => CultureInfo.CurrentCulture = _previous;
    }

    /// <summary>A stream that records writes, flushes, seeks and disposal.</summary>
    public sealed class RecordingStream : Stream
    {
        private readonly MemoryStream _inner = new();

        public int WriteCalls { get; private set; }

        public int MaxWriteLength { get; private set; }

        public int FlushCalls { get; private set; }

        public int FlushesAfterLastWrite { get; private set; }

        public bool Disposed { get; private set; }

        public bool SeekAttempted { get; private set; }

        public byte[] Bytes => _inner.ToArray();

        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => !Disposed;

        public override long Length
        {
            get
            {
                SeekAttempted = true;
                throw new NotSupportedException();
            }
        }

        public override long Position
        {
            get
            {
                SeekAttempted = true;
                throw new NotSupportedException();
            }
            set
            {
                SeekAttempted = true;
                throw new NotSupportedException();
            }
        }

        public override void Flush()
        {
            FlushCalls++;
            FlushesAfterLastWrite++;
        }

        public override Task FlushAsync(CancellationToken cancellationToken)
        {
            Flush();
            return Task.CompletedTask;
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin)
        {
            SeekAttempted = true;
            throw new NotSupportedException();
        }

        public override void SetLength(long value)
        {
            SeekAttempted = true;
            throw new NotSupportedException();
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            WriteCalls++;
            FlushesAfterLastWrite = 0;
            MaxWriteLength = Math.Max(MaxWriteLength, count);
            _inner.Write(buffer, offset, count);
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            WriteCalls++;
            FlushesAfterLastWrite = 0;
            MaxWriteLength = Math.Max(MaxWriteLength, buffer.Length);
            _inner.Write(buffer.Span);
            return ValueTask.CompletedTask;
        }

        protected override void Dispose(bool disposing)
        {
            Disposed = true;
            base.Dispose(disposing);
        }
    }
}

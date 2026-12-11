// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Text;

using QDay.Core.Algorithms;
using QDay.Core.Model;

using static QDay.Reporting.Tests.CsvTestSupport;

namespace QDay.Reporting.Tests;

internal static class MarkdownTestSupport
{
    public static readonly string[] Hostile =
    [
        "[x](https://evil.example)",
        "![x](https://evil.example/p.png)",
        "<script>alert(1)</script>",
        "a|b",
        "x\n# heading",
        "x\r\n# heading",
        "``````",
        "`",
        "@someone",
        "https://evil.example",
        "x@evil.example",
        "a\\|b",
        "a\\\\|b",
        "a\\\\\\|b",
    ];

    /// <summary>Every place of the document where a value from the scan is written.</summary>
    public static readonly string[] Places =
    [
        "asset name", "title", "description", "subject", "issuer", "resource id", "resource type", "error code", "scope name",
        "factor name", "factor reason", "tool name", "tool version", "rule id", "analyzer", "thumbprint", "algorithm name", "asset id",
    ];

    public static async Task<string> WriteTextAsync(ScanReport report)
    {
        using var stream = new MemoryStream();
        await new MarkdownReportWriter().WriteAsync(report, stream, TestContext.Current.CancellationToken);
        return new UTF8Encoding(false, true).GetString(stream.ToArray());
    }

    public static async Task<byte[]> WriteMarkdownBytesAsync(ScanReport report)
    {
        using var stream = new MemoryStream();
        await new MarkdownReportWriter().WriteAsync(report, stream, TestContext.Current.CancellationToken);
        return stream.ToArray();
    }

    public static ScanScope Scope(string id = "sub-1", string? displayName = "Production") => new()
    {
        ProviderName = "azure",
        Kind = "subscription",
        Id = id,
        DisplayName = displayName,
    };

    public static ScopeOutcome Outcome(ScanScope? scope = null) => new()
    {
        Scope = scope ?? Scope(),
        AnalyzerId = "azure.keyvault",
        Status = ScopeStatus.Completed,
        ResourcesExamined = 12,
        ResourcesSkipped = 1,
        AssetsFound = 2,
    };

    /// <summary>The small fixed result: two findings with certificates, one whose asset is missing, a skipped resource, an unresolved target, a scope.</summary>
    public static ScanReport FixedReport()
    {
        var a1 = Asset("a1", "web-cert", Certificate("CN=web, O=Example", notAfter: new DateTimeOffset(2031, 3, 4, 23, 59, 0, TimeSpan.Zero))) with
        {
            Algorithms = [new AlgorithmUse { Algorithm = AlgorithmCatalog.Rsa(2048), Role = AlgorithmRole.PublicKey }],
        };
        var apiCertificate = Certificate("CN=api", new DateTimeOffset(2024, 5, 6, 0, 0, 0, TimeSpan.Zero), new DateTimeOffset(2026, 7, 8, 0, 0, 0, TimeSpan.Zero)) with { IsCertificateAuthority = false };
        var a2 = Asset("a2", "api-cert", apiCertificate) with
        {
            Algorithms = [new AlgorithmUse { Algorithm = AlgorithmCatalog.EllipticCurve("P-256"), Role = AlgorithmRole.PublicKey }],
        };

        // The one asset of the report that is quantum-safe: no finding is about it.
        var a3 = AssetWithSafety("a3", QuantumSafety.Safe) with { Name = "pq-cert" };
        var f1 = Finding("a1", "QDAY1001", 80, "RSA key in a long-lived certificate") with
        {
            Priority = FindingPriority.Critical,
            Description = "The certificate uses RSA.",
            Factors =
            [
                new ScoreFactor { Name = "VulnerableAlgorithm", Points = 40, Reason = "RSA is quantum-vulnerable" },
                new ScoreFactor { Name = "Expired", Points = -30, Reason = "The certificate has expired" },
            ],
        };
        var f2 = Finding("a2", "QDAY1002", 55, "EC key") with
        {
            Priority = FindingPriority.Medium,
            Exposure = ExposureType.Confidentiality,
            Remediability = Remediability.ProviderControlled,
            Description = "The certificate uses an elliptic curve.",
        };
        var f3 = Finding("ghost", "QDAY1003", 10, "Unknown key") with
        {
            Priority = FindingPriority.Low,
            Exposure = ExposureType.Unknown,
            Remediability = Remediability.Unknown,
            Description = "The asset is not in the result.",
        };
        var result = Result([a1, a2, a3], [f1, f2, f3], [Skipped("/skipped/1", "AuthorizationFailed")], [Unresolved()]) with
        {
            Status = ScanStatus.Partial,
            Scopes = [Outcome()],
        };
        return new ScanReport(result, "1.2.3");
    }

    /// <summary>A report that has the hostile value in exactly one place, and an ordinary value everywhere else.</summary>
    public static ScanReport HostileReport(string place, string value) => BuildReport((p, normal) => p == place ? value : normal);

    /// <summary>A report that has the value in every place of <see cref="Places"/> at once.</summary>
    public static ScanReport EveryPlaceReport(string value) => BuildReport((_, _) => value);

    /// <summary>
    /// Builds the report of <see cref="HostileReport"/>. The finding whose asset is found and the one whose asset is missing both use
    /// the algorithm of the place "algorithm name", which is the curve <c>EC-{value}</c> because the catalog keeps the text of a curve
    /// it does not list. The finding whose asset is missing has the "asset id" as its asset ID.
    /// </summary>
    private static ScanReport BuildReport(Func<string, string, string> pick)
    {
        string V(string p, string normal) => pick(p, normal);

        var certificate = Certificate(V("subject", "CN=host")) with
        {
            Issuer = V("issuer", "CN=issuer"),
            Sha256Thumbprint = V("thumbprint", "AABB"),
        };
        var asset = Asset("a1", V("asset name", "cert"), certificate) with
        {
            Location = new AssetLocation
            {
                ProviderId = "azure",
                ResourceId = V("resource id", "/res/a1"),
                ResourceType = V("resource type", "type"),
            },
        };
        var algorithm = V("algorithm name", string.Empty) is { Length: > 0 } curve ? new AlgorithmUse { Algorithm = AlgorithmCatalog.EllipticCurve(curve), Role = AlgorithmRole.PublicKey } : null;
        var finding = Finding("a1", V("rule id", "QDAY1001"), 80, V("title", "Title")) with
        {
            Description = V("description", "description"),
            Factors = [new ScoreFactor { Name = V("factor name", "Factor"), Points = 5, Reason = V("factor reason", "Reason") }],
        };
        var ghost = Finding(V("asset id", "ghost"), "QDAY1002", 10, "Other") with { Description = "Other" };
        if (algorithm is not null)
        {
            finding = finding with { Algorithm = algorithm };
            ghost = ghost with { Algorithm = algorithm };
        }

        var skipped = Skipped(V("resource id", "/skipped/1"), V("error code", "AuthorizationFailed")) with { ResourceType = V("resource type", "type") };
        var unresolved = Unresolved() with { Id = V("resource id", "sub-1"), ErrorCode = V("error code", "SubscriptionNotFound"), Kind = V("resource type", "subscription") };
        var scope = Scope(V("resource id", "sub-1"), V("scope name", "Production")) with { Kind = V("resource type", "subscription") };
        var outcome = Outcome(scope) with { AnalyzerId = V("analyzer", "azure.keyvault") };
        var result = Result([asset], [finding, ghost], [skipped], [unresolved]) with { Scopes = [outcome], Status = ScanStatus.Partial };
        return new ScanReport(result, V("tool version", "1.2.3"), V("tool name", "QDay"));
    }

    public static ScanReport LargeMarkdownReport(int count) =>
        Report(Result(
            [Asset("a", "cert", Certificate())],
            [.. Enumerable.Range(0, count).Select(i => Finding("a", "QDAY" + i.ToString("0000", System.Globalization.CultureInfo.InvariantCulture), 80 - (i % 50)))]));

    /// <summary>Returns the text of a line outside its code spans, following the CommonMark rule: a run of k backticks opens a span that the next run of exactly k backticks closes.</summary>
    public static string OutsideCodeSpans(string line)
    {
        var outside = new StringBuilder();
        var i = 0;
        while (i < line.Length)
        {
            if (line[i] != '`')
            {
                outside.Append(line[i++]);
                continue;
            }

            var start = i;
            while (i < line.Length && line[i] == '`')
            {
                i++;
            }

            var length = i - start;
            var j = i;
            var closed = false;
            while (j < line.Length)
            {
                if (line[j] != '`')
                {
                    j++;
                    continue;
                }

                var runStart = j;
                while (j < line.Length && line[j] == '`')
                {
                    j++;
                }

                if (j - runStart == length)
                {
                    closed = true;
                    break;
                }
            }

            if (closed)
            {
                i = j;
            }
            else
            {
                outside.Append(line, start, length);
            }
        }

        return outside.ToString();
    }

    /// <summary>Counts the cells of a table row, as a renderer that pairs a backslash with the character after it (when <paramref name="pairFromLeft"/>) or one that only looks at the character before a pipe.</summary>
    public static int CellCount(string row, bool pairFromLeft)
    {
        var splits = 0;
        for (var i = 0; i < row.Length; i++)
        {
            if (pairFromLeft && row[i] == '\\')
            {
                i++;
            }
            else if (row[i] == '|' && (pairFromLeft || i == 0 || row[i - 1] != '\\'))
            {
                splits++;
            }
        }

        return splits - 1;
    }
}

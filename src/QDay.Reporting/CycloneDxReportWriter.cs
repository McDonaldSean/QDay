// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text.Json;

using QDay.Core.Algorithms;
using QDay.Core.Milestones;
using QDay.Core.Model;

namespace QDay.Reporting;

/// <summary>
/// Writes a report as a CycloneDX 1.6 bill of materials of the cryptography found (a CBOM): JSON, UTF-8 without a byte order mark, LF
/// line ends, one line feed at the end.
/// </summary>
/// <remarks>
/// <para>
/// What a consumer must know. The document is CycloneDX 1.6. Every asset of the scan is a component of the type
/// <c>cryptographic-asset</c> with the reference <c>asset-{n}</c>, where <c>n</c> is its position in the scan result, counted from 1. A
/// certificate is a component whose <c>certificateProperties</c> point at two more components: the public key of the certificate
/// (<c>key-{n}</c>, a <c>related-crypto-material</c> of the type <c>public-key</c>) and the algorithm of its signature. Every algorithm is
/// a component of its own (<c>algorithm-{m}</c>). One algorithm component stands for one pair of an algorithm and a primitive, however many
/// assets use it. The <c>dependencies</c> list has one entry for every component, so that every reference is also a node.
/// </para>
/// <para>
/// CycloneDX describes an algorithm by its primitive, and the scanner knows only the family of an algorithm and the role of its use, so the
/// primitive is chosen from both. RSA is <c>signature</c> when it is used to sign and <c>pke</c> otherwise. An elliptic-curve algorithm is
/// <c>key-agree</c> when it is used for key exchange, encryption or key wrapping, and <c>signature</c> otherwise: an elliptic-curve key
/// that is only found in a certificate or a key is reported as a signature algorithm, not as a key-agreement algorithm, because the scanner
/// cannot tell what such a key is used for. DSA, EdDSA, ML-DSA, SLH-DSA, LMS and XMSS are <c>signature</c>; Diffie-Hellman and the
/// Montgomery curves are <c>key-agree</c>; ML-KEM is <c>kem</c>; hybrid key exchanges and composite signatures are <c>combiner</c>; AES and
/// Triple DES are <c>block-cipher</c>; ChaCha20 is <c>stream-cipher</c>; everything else is <c>unknown</c>.
/// </para>
/// <para>
/// <c>nistQuantumSecurityLevel</c> is the NIST post-quantum security category from 0 to 6, written only where the scanner can name one. The
/// value <c>0</c> means that the algorithm gives no protection against a quantum computer: every algorithm that a large quantum computer can
/// break has it, and so has Triple DES. The categories of ML-KEM, ML-DSA and SLH-DSA are those of FIPS 203, 204 and 205; those of AES are
/// the definition of the categories.
/// </para>
/// <para>
/// The scan results are inventory, and an inventory of a cloud estate is never proven complete: also a scan that read everything it was given
/// covers only the kinds of resource the scanner supports. So the single composition says <c>incomplete</c> when the scan was not complete,
/// something was skipped, a target was not resolved or a scope failed, and <c>unknown</c> otherwise. It is never <c>complete</c>. The
/// resources that were skipped, the targets that were not resolved and the scopes that failed are listed in the properties of the
/// metadata. The reasons are in the SARIF, Markdown and CSV reports.
/// </para>
/// <para>
/// Every value of the scan is written unchanged (the file is for programs, like the CSV; a viewer for people must clean the text itself); an
/// unpaired surrogate is written as U+FFFD. The file is pure ASCII: every other character is a <c>\uXXXX</c> escape, so a parser gives the
/// original text back and nothing invisible can hide in the file. The <c>timestamp</c> is the time the scan finished. Every write takes a
/// new random serial number; apart from that, the output is a pure function of the report.
/// </para>
/// <para>
/// For a curve that the scanner has no name for, <c>curve</c> is the text the provider gave, which can be an object identifier. The schema
/// allows a tool <c>version</c> of at most 1,024 characters: a version of more than 1,024 UTF-16 code units is not written as
/// <c>version</c> but, whole and unchanged, as the first property of the metadata, <c>qday:tool:version</c>.
/// </para>
/// <para>
/// The dated milestones that apply to a component are in its properties: <c>qday:milestone:earliest</c> (the ID of the earliest, which does not depend on today's date) and <c>qday:milestone:earliestDate</c>
/// (its date, <c>yyyy-MM-dd</c>), then one <c>qday:milestone</c> for each milestone, earliest first. A component without a milestone has none of them. The metadata
/// has <c>qday:milestones:asOf</c>, the date QDay's list was last updated, and for every milestone <c>qday:milestone:&lt;id&gt;:title</c>, <c>:scope</c> (who it applies to), <c>:date</c> and <c>:source</c>, so that an ID can be looked up. The milestones are information; they change no other value of the document.
/// </para>
/// <para>
/// The document is written in pieces while the report is walked, and one element (a component, a dependency) is never split, so the memory
/// that is needed is that of the largest element, not of the report. The token is looked at between two elements and before every write
/// to the stream and before the flush.
/// </para>
/// </remarks>
public sealed class CycloneDxReportWriter : ReportWriter
{
    private const string Schema = "http://cyclonedx.org/schema/bom-1.6.schema.json";
    private const string ComponentType = "cryptographic-asset";
    private const string Unnamed = "(unnamed)";

    // The schema allows a tool version of at most 1,024 characters (it counts code points; UTF-16 code units are on the safe side).
    private const int MaxVersionLength = 1024;

    private readonly Func<Guid> _serial;

    /// <summary>Creates a writer that gives every write a new random serial number.</summary>
    public CycloneDxReportWriter()
        : this(Guid.NewGuid)
    {
    }

    /// <summary>Creates a writer with its own source of serial numbers, for the tests.</summary>
    /// <param name="serial">Called once for every write.</param>
    internal CycloneDxReportWriter(Func<Guid> serial)
    {
        ArgumentNullException.ThrowIfNull(serial);
        _serial = serial;
    }

    /// <inheritdoc/>
    public override string Format => "cbom";

    /// <inheritdoc/>
    public override string DefaultFileName => "qday-report.cdx.json";

    /// <inheritdoc/>
    protected override async Task WriteCoreAsync(ScanReport report, Stream output, CancellationToken cancellationToken)
    {
        // The stream is touched only through ReportJson, whose Dispose never reaches it (see there).
        using var json = new ReportJson(output);
        var w = json.Writer;
        var result = report.Result;
        var plan = Plan.Build(result);

        w.WriteStartObject();
        w.WriteString("$schema", Schema);
        w.WriteString("bomFormat", "CycloneDX");
        w.WriteString("specVersion", "1.6");
        w.WriteString("serialNumber", "urn:uuid:" + _serial().ToString("D", CultureInfo.InvariantCulture));
        w.WriteNumber("version", 1);

        await WriteMetadataAsync(json, report, cancellationToken).ConfigureAwait(false);

        w.WriteStartArray("components");
        var bestFindings = BestFindingByAsset(result);
        foreach (var asset in plan.Assets)
        {
            WriteAssetComponent(w, asset, bestFindings);
            await json.DrainIfNeededAsync(cancellationToken).ConfigureAwait(false);
            if (asset.KeyUse >= 0)
            {
                WriteKeyComponent(w, asset);
                await json.DrainIfNeededAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        foreach (var algorithm in plan.Algorithms)
        {
            WriteAlgorithmComponent(w, algorithm);
            await json.DrainIfNeededAsync(cancellationToken).ConfigureAwait(false);
        }

        w.WriteEndArray();

        w.WriteStartArray("dependencies");
        foreach (var asset in plan.Assets)
        {
            WriteAssetDependency(w, asset);
            await json.DrainIfNeededAsync(cancellationToken).ConfigureAwait(false);
            if (asset.KeyUse >= 0)
            {
                w.WriteStartObject();
                w.WriteString("ref", asset.KeyReference);
                w.WriteStartArray("dependsOn");
                w.WriteStringValue(asset.Uses[asset.KeyUse].Reference);
                w.WriteEndArray();
                w.WriteEndObject();
                await json.DrainIfNeededAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        foreach (var algorithm in plan.Algorithms)
        {
            w.WriteStartObject();
            w.WriteString("ref", algorithm.Reference);
            w.WriteEndObject();
            await json.DrainIfNeededAsync(cancellationToken).ConfigureAwait(false);
        }

        w.WriteEndArray();

        // Never "complete": a scan covers only the kinds of resource the scanner supports.
        w.WriteStartArray("compositions");
        w.WriteStartObject();
        w.WriteString("aggregate", ScanFacts.IsIncomplete(result) ? "incomplete" : "unknown");
        w.WriteEndObject();
        w.WriteEndArray();

        w.WriteEndObject();

        await json.CompleteAsync(cancellationToken).ConfigureAwait(false);
    }

    private static async Task WriteMetadataAsync(ReportJson json, ScanReport report, CancellationToken cancellationToken)
    {
        var w = json.Writer;
        var result = report.Result;

        w.WriteStartObject("metadata");
        w.WriteString("timestamp", ReportText.UtcSeconds(result.CompletedAt));
        w.WriteStartArray("lifecycles");
        w.WriteStartObject();
        w.WriteString("phase", "discovery");
        w.WriteEndObject();
        w.WriteEndArray();

        w.WriteStartObject("tools");
        w.WriteStartArray("components");
        w.WriteStartObject();
        w.WriteString("type", "application");
        WriteString(w, "name", report.ToolName);
        var longVersion = report.ToolVersion is { Length: > MaxVersionLength };
        if (!longVersion)
        {
            WriteString(w, "version", report.ToolVersion);
        }

        w.WriteEndObject();
        w.WriteEndArray();
        w.WriteEndObject();

        w.WriteStartArray("properties");
        if (longVersion)
        {
            WriteProperty(w, "qday:tool:version", report.ToolVersion);
        }

        WriteProperty(w, "qday:scan:status", ReportText.EnumText(result.Status));
        WriteProperty(w, "qday:scan:startedAt", ReportText.UtcSeconds(result.StartedAt));
        WriteProperty(w, "qday:scan:completedAt", ReportText.UtcSeconds(result.CompletedAt));
        foreach (var skipped in result.Skipped)
        {
            WriteProperty(w, "qday:scan:skippedResource", skipped.ResourceId);
            await json.DrainIfNeededAsync(cancellationToken).ConfigureAwait(false);
        }

        foreach (var target in result.UnresolvedTargets)
        {
            WriteProperty(w, "qday:scan:unresolvedTarget", target.Id);
            await json.DrainIfNeededAsync(cancellationToken).ConfigureAwait(false);
        }

        // One property for each failed scope, however many of its analyzers failed on it.
        var failedScopes = new HashSet<(string, string, string)>();
        foreach (var outcome in result.Scopes)
        {
            if (outcome.Status == ScopeStatus.Failed && failedScopes.Add((outcome.Scope.ProviderName, outcome.Scope.Kind, outcome.Scope.Id)))
            {
                WriteProperty(w, "qday:scan:failedScope", outcome.Scope.Id);
                await json.DrainIfNeededAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        WriteProperty(w, "qday:milestones:asOf", ReportText.MilestoneAsOf());

        // Every milestone of the catalog, so that an ID on a component says who it applies to: the scope travels with the ID.
        foreach (var milestone in MilestoneCatalog.All)
        {
            var prefix = "qday:milestone:" + milestone.Id + ":";
            WriteProperty(w, prefix + "title", milestone.Title);
            WriteProperty(w, prefix + "scope", milestone.Scope);
            WriteProperty(w, prefix + "date", ReportText.MilestoneDay(milestone));
            foreach (var source in milestone.Sources)
            {
                WriteProperty(w, prefix + "source", source.Name + " " + source.Url);
            }
        }
        w.WriteEndArray();
        w.WriteEndObject();
    }

    private static void WriteString(Utf8JsonWriter w, string name, string? value)
    {
        if (value is not null)
        {
            w.WriteString(name, value);
        }
    }

    private static void WriteNonEmptyString(Utf8JsonWriter w, string name, string? value)
    {
        if (!string.IsNullOrEmpty(value))
        {
            w.WriteString(name, value);
        }
    }

    // A property of a component: a name and a value that is always a string. A value that is null is left out.
    private static void WriteProperty(Utf8JsonWriter w, string name, string? value)
    {
        if (value is null)
        {
            return;
        }

        w.WriteStartObject();
        w.WriteString("name", name);
        w.WriteString("value", value);
        w.WriteEndObject();
    }

    private static string Number(int value) => value.ToString(CultureInfo.InvariantCulture);

    private static string Bool(bool value) => value ? "true" : "false";

    // For each asset ID, the finding with the highest score; the first one in the order of the findings when several share it.
    // A null asset ID matches nothing.
    private static Dictionary<string, Finding> BestFindingByAsset(ScanResult result)
    {
        var best = new Dictionary<string, Finding>(StringComparer.Ordinal);
        foreach (var finding in result.Findings)
        {
            if (finding.AssetId is null)
            {
                continue;
            }

            if (!best.TryGetValue(finding.AssetId, out var current) || finding.Score > current.Score)
            {
                best[finding.AssetId] = finding;
            }
        }

        return best;
    }

    private static bool IsHex(string? value, int length)
    {
        if (value is null || value.Length != length)
        {
            return false;
        }

        foreach (var c in value)
        {
            if (!char.IsAsciiHexDigit(c))
            {
                return false;
            }
        }

        return true;
    }

    private static string AlgorithmName(CryptoAlgorithm algorithm) =>
        !string.IsNullOrEmpty(algorithm.Name) ? algorithm.Name : !string.IsNullOrEmpty(algorithm.Oid) ? algorithm.Oid : Unnamed;

    private static string AssetName(CryptoAsset asset) =>
        !string.IsNullOrEmpty(asset.Name) ? asset.Name : !string.IsNullOrEmpty(asset.Id) ? asset.Id : Unnamed;

    private static string Primitive(CryptoAlgorithm algorithm, AlgorithmRole role) => algorithm.Family switch
    {
        AlgorithmFamily.Rsa => role == AlgorithmRole.Signature ? "signature" : "pke",
        AlgorithmFamily.EllipticCurve => role is AlgorithmRole.KeyExchange or AlgorithmRole.Encryption or AlgorithmRole.KeyWrap ? "key-agree" : "signature",
        AlgorithmFamily.Dsa or AlgorithmFamily.EdDsa or AlgorithmFamily.MlDsa or AlgorithmFamily.SlhDsa or AlgorithmFamily.Lms or AlgorithmFamily.Xmss => "signature",
        AlgorithmFamily.DiffieHellman or AlgorithmFamily.MontgomeryDh => "key-agree",
        AlgorithmFamily.MlKem => "kem",
        AlgorithmFamily.HybridKeyExchange or AlgorithmFamily.CompositeSignature => "combiner",
        AlgorithmFamily.Aes or AlgorithmFamily.TripleDes => "block-cipher",
        AlgorithmFamily.ChaCha20 => "stream-cipher",
        _ => "unknown",
    };

    private static string? ParameterSetIdentifier(CryptoAlgorithm algorithm)
    {
        var prefix = algorithm.Family switch
        {
            AlgorithmFamily.MlKem => "ML-KEM-",
            AlgorithmFamily.MlDsa => "ML-DSA-",
            AlgorithmFamily.SlhDsa => "SLH-DSA-",
            _ => null,
        };
        if (prefix is not null && algorithm.Name is { } name && name.StartsWith(prefix, StringComparison.Ordinal))
        {
            return name[prefix.Length..];
        }

        return algorithm.Family != AlgorithmFamily.EllipticCurve && algorithm.KeySizeBits is { } bits ? Number(bits) : null;
    }

    private static int? NistQuantumSecurityLevel(CryptoAlgorithm algorithm)
    {
        if (algorithm.Safety == QuantumSafety.Vulnerable)
        {
            return 0;
        }

        var name = algorithm.Name ?? string.Empty;
        return algorithm.Family switch
        {
            AlgorithmFamily.MlKem => name switch
            {
                "ML-KEM-512" => 1,
                "ML-KEM-768" => 3,
                "ML-KEM-1024" => 5,
                _ => null,
            },
            AlgorithmFamily.MlDsa => name switch
            {
                "ML-DSA-44" => 2,
                "ML-DSA-65" => 3,
                "ML-DSA-87" => 5,
                _ => null,
            },
            AlgorithmFamily.SlhDsa =>
                name.Contains("-128", StringComparison.Ordinal) ? 1
                : name.Contains("-192", StringComparison.Ordinal) ? 3
                : name.Contains("-256", StringComparison.Ordinal) ? 5
                : null,
            AlgorithmFamily.Aes => algorithm.KeySizeBits switch
            {
                128 => 1,
                192 => 3,
                256 => 5,
                _ => null,
            },
            AlgorithmFamily.TripleDes => 0,
            AlgorithmFamily.HybridKeyExchange =>
                name.EndsWith("MLKEM768", StringComparison.Ordinal) ? 3
                : name.EndsWith("MLKEM1024", StringComparison.Ordinal) ? 5
                : null,
            _ => null,
        };
    }

    private static void WriteAssetComponent(Utf8JsonWriter w, AssetPlan plan, Dictionary<string, Finding> bestFindings)
    {
        var asset = plan.Asset;
        var certificate = asset.Certificate;
        var fits256 = certificate is not null && IsHex(certificate.Sha256Thumbprint, 64);
        var fits1 = certificate is not null && IsHex(certificate.Sha1Thumbprint, 40);

        w.WriteStartObject();
        w.WriteString("type", ComponentType);
        w.WriteString("bom-ref", plan.Reference);
        w.WriteString("name", AssetName(asset));

        if (certificate is not null && (fits256 || fits1))
        {
            w.WriteStartArray("hashes");
            if (fits256)
            {
                WriteHash(w, "SHA-256", certificate.Sha256Thumbprint);
            }

            if (fits1)
            {
                WriteHash(w, "SHA-1", certificate.Sha1Thumbprint);
            }

            w.WriteEndArray();
        }

        if (!string.IsNullOrEmpty(asset.Location.ResourceId))
        {
            w.WriteStartObject("evidence");
            w.WriteStartArray("occurrences");
            w.WriteStartObject();
            w.WriteString("location", asset.Location.ResourceId);
            w.WriteEndObject();
            w.WriteEndArray();
            w.WriteEndObject();
        }

        WriteAssetCryptoProperties(w, plan);

        w.WriteStartArray("properties");
        WriteProperty(w, "qday:asset:id", asset.Id);
        WriteProperty(w, "qday:asset:kind", ReportText.EnumText(asset.Kind));
        WriteProperty(w, "qday:asset:remediability", ReportText.EnumText(asset.Remediability));
        if (asset.Id is not null && bestFindings.TryGetValue(asset.Id, out var finding))
        {
            WriteProperty(w, "qday:asset:priority", ReportText.EnumText(finding.Priority));
            WriteProperty(w, "qday:asset:score", Number(finding.Score));
        }

        var milestones = asset.Milestones;
        if (milestones.Count > 0)
        {
            WriteProperty(w, "qday:milestone:earliest", milestones[0].Id);
            WriteProperty(w, "qday:milestone:earliestDate", ReportText.MilestoneDay(milestones[0]));
            foreach (var milestone in milestones)
            {
                WriteProperty(w, "qday:milestone", milestone.Id);
            }
        }

        var location = asset.Location;
        WriteProperty(w, "qday:location:provider", location.ProviderId);
        WriteProperty(w, "qday:location:resourceType", location.ResourceType);
        WriteProperty(w, "qday:location:resourceId", location.ResourceId);
        WriteProperty(w, "qday:location:parentResourceId", location.ParentResourceId);
        WriteProperty(w, "qday:location:accountId", location.AccountId);
        WriteProperty(w, "qday:location:scopeId", location.ScopeId);
        WriteProperty(w, "qday:location:region", location.Region);

        if (certificate is not null)
        {
            WriteProperty(w, "qday:certificate:serialNumber", certificate.SerialNumber);
            WriteProperty(w, "qday:certificate:isCertificateAuthority", Bool(certificate.IsCertificateAuthority));
            if (certificate.PathLengthConstraint is { } pathLength)
            {
                WriteProperty(w, "qday:certificate:pathLengthConstraint", Number(pathLength));
            }

            WriteProperty(w, "qday:certificate:isSelfIssued", Bool(certificate.IsSelfIssued));
            foreach (var name in certificate.SubjectAlternativeNames)
            {
                WriteProperty(w, "qday:certificate:subjectAlternativeName", name);
            }

            foreach (var usage in certificate.KeyUsages)
            {
                WriteProperty(w, "qday:certificate:keyUsage", usage);
            }

            foreach (var usage in certificate.ExtendedKeyUsages)
            {
                WriteProperty(w, "qday:certificate:extendedKeyUsage", usage);
            }

            if (!fits256)
            {
                WriteProperty(w, "qday:certificate:sha256Thumbprint", certificate.Sha256Thumbprint);
            }

            if (!fits1)
            {
                WriteProperty(w, "qday:certificate:sha1Thumbprint", certificate.Sha1Thumbprint);
            }
        }

        if (asset.Properties.Count > 0)
        {
            // The key of a dictionary is data: it is part of the text of a property name (a JSON string), never a JSON property name.
            var entries = new KeyValuePair<string, string>[asset.Properties.Count];
            var count = 0;
            foreach (var entry in asset.Properties)
            {
                entries[count++] = entry;
            }

            Array.Sort(entries, static (a, b) => string.CompareOrdinal(a.Key, b.Key));
            foreach (var (key, value) in entries)
            {
                WriteProperty(w, "qday:asset:property:" + key, value);
            }
        }

        w.WriteEndArray();
        w.WriteEndObject();
    }

    private static void WriteHash(Utf8JsonWriter w, string algorithm, string content)
    {
        w.WriteStartObject();
        w.WriteString("alg", algorithm);
        w.WriteString("content", content);
        w.WriteEndObject();
    }

    private static void WriteAssetCryptoProperties(Utf8JsonWriter w, AssetPlan plan)
    {
        var asset = plan.Asset;
        w.WriteStartObject("cryptoProperties");
        switch (asset.Kind)
        {
            case CryptoAssetKind.Certificate:
                w.WriteString("assetType", "certificate");
                w.WriteStartObject("certificateProperties");
                if (asset.Certificate is { } certificate)
                {
                    WriteString(w, "subjectName", certificate.Subject);
                    WriteString(w, "issuerName", certificate.Issuer);
                    w.WriteString("notValidBefore", ReportText.UtcSeconds(certificate.NotBefore));
                    w.WriteString("notValidAfter", ReportText.UtcSeconds(certificate.NotAfter));
                }

                for (var i = 0; i < asset.Algorithms.Count; i++)
                {
                    if (asset.Algorithms[i].Role == AlgorithmRole.Signature)
                    {
                        w.WriteString("signatureAlgorithmRef", plan.Uses[i].Reference);
                        break;
                    }
                }

                if (plan.KeyUse >= 0)
                {
                    w.WriteString("subjectPublicKeyRef", plan.KeyReference);
                }

                w.WriteString("certificateFormat", "X.509");
                w.WriteEndObject();
                break;
            case CryptoAssetKind.Protocol:
                w.WriteString("assetType", "protocol");
                w.WriteStartObject("protocolProperties");
                w.WriteString("type", "unknown");
                var references = plan.DistinctUses(skip: -1);
                if (references.Count > 0)
                {
                    w.WriteStartArray("cryptoRefArray");
                    foreach (var reference in references)
                    {
                        w.WriteStringValue(reference.Reference);
                    }

                    w.WriteEndArray();
                }

                w.WriteEndObject();
                break;
            default:
                w.WriteString("assetType", "related-crypto-material");
                w.WriteStartObject("relatedCryptoMaterialProperties");
                w.WriteString("type", asset.Kind == CryptoAssetKind.Key ? "key" : "unknown");
                if (plan.Uses.Count > 0)
                {
                    w.WriteString("algorithmRef", plan.Uses[0].Reference);
                    if (plan.Uses[0].Algorithm.KeySizeBits is { } size)
                    {
                        w.WriteNumber("size", size);
                    }
                }

                w.WriteEndObject();
                break;
        }

        w.WriteEndObject();
    }

    private static void WriteKeyComponent(Utf8JsonWriter w, AssetPlan plan)
    {
        var algorithm = plan.Uses[plan.KeyUse];
        w.WriteStartObject();
        w.WriteString("type", ComponentType);
        w.WriteString("bom-ref", plan.KeyReference);
        w.WriteString("name", AlgorithmName(algorithm.Algorithm));
        w.WriteStartObject("cryptoProperties");
        w.WriteString("assetType", "related-crypto-material");
        w.WriteStartObject("relatedCryptoMaterialProperties");
        w.WriteString("type", "public-key");
        w.WriteString("algorithmRef", algorithm.Reference);
        if (algorithm.Algorithm.KeySizeBits is { } size)
        {
            w.WriteNumber("size", size);
        }

        w.WriteEndObject();
        w.WriteEndObject();
        w.WriteEndObject();
    }

    private static void WriteAlgorithmComponent(Utf8JsonWriter w, AlgorithmComponent component)
    {
        var algorithm = component.Algorithm;
        w.WriteStartObject();
        w.WriteString("type", ComponentType);
        w.WriteString("bom-ref", component.Reference);
        w.WriteString("name", AlgorithmName(algorithm));
        w.WriteStartObject("cryptoProperties");
        w.WriteString("assetType", "algorithm");
        w.WriteStartObject("algorithmProperties");
        w.WriteString("primitive", component.Primitive);
        if (ParameterSetIdentifier(algorithm) is { } parameterSet)
        {
            w.WriteString("parameterSetIdentifier", parameterSet);
        }

        if (algorithm.Family == AlgorithmFamily.EllipticCurve)
        {
            WriteNonEmptyString(w, "curve", algorithm.ParameterSet);
        }

        if (NistQuantumSecurityLevel(algorithm) is { } level)
        {
            w.WriteNumber("nistQuantumSecurityLevel", level);
        }

        w.WriteEndObject();
        WriteNonEmptyString(w, "oid", algorithm.Oid);
        w.WriteEndObject();

        w.WriteStartArray("properties");
        WriteProperty(w, "qday:algorithm:family", ReportText.EnumText(algorithm.Family));
        WriteProperty(w, "qday:algorithm:quantumSafety", ReportText.EnumText(algorithm.Safety));
        WriteProperty(w, "qday:algorithm:safetyReason", algorithm.SafetyReason);
        WriteProperty(w, "qday:algorithm:hash", algorithm.HashAlgorithm);
        if (algorithm.KeySizeBits is { } bits)
        {
            WriteProperty(w, "qday:algorithm:keySizeBits", Number(bits));
        }

        w.WriteEndArray();
        w.WriteEndObject();
    }

    private static void WriteAssetDependency(Utf8JsonWriter w, AssetPlan plan)
    {
        var uses = plan.DistinctUses(skip: plan.KeyUse);
        w.WriteStartObject();
        w.WriteString("ref", plan.Reference);
        if (plan.KeyUse >= 0 || uses.Count > 0)
        {
            w.WriteStartArray("dependsOn");
            if (plan.KeyUse >= 0)
            {
                w.WriteStringValue(plan.KeyReference);
            }

            foreach (var use in uses)
            {
                w.WriteStringValue(use.Reference);
            }

            w.WriteEndArray();
        }

        w.WriteEndObject();
    }

    // One algorithm component stands for one pair of an algorithm (compared by value) and a primitive.
    private sealed class AlgorithmComponent(int number, CryptoAlgorithm algorithm, string primitive)
    {
        public string Reference { get; } = "algorithm-" + number.ToString(CultureInfo.InvariantCulture);

        public CryptoAlgorithm Algorithm { get; } = algorithm;

        public string Primitive { get; } = primitive;
    }

    // The components of one asset: the reference of its algorithm component for each of its uses, and which use became the key.
    private sealed class AssetPlan(int number, CryptoAsset asset)
    {
        public CryptoAsset Asset { get; } = asset;

        public string Reference { get; } = "asset-" + number.ToString(CultureInfo.InvariantCulture);

        public string KeyReference { get; } = "key-" + number.ToString(CultureInfo.InvariantCulture);

        // The algorithm component of every use of the asset, in the order of its Algorithms.
        public List<AlgorithmComponent> Uses { get; } = new(asset.Algorithms.Count);

        // The index of the use that became the key component, or -1.
        public int KeyUse { get; set; } = -1;

        // The algorithm components of the uses, each once, in order, without the use with the index skip.
        public List<AlgorithmComponent> DistinctUses(int skip)
        {
            var distinct = new List<AlgorithmComponent>(Uses.Count);
            var seen = new HashSet<AlgorithmComponent>();
            for (var i = 0; i < Uses.Count; i++)
            {
                if (i != skip && seen.Add(Uses[i]))
                {
                    distinct.Add(Uses[i]);
                }
            }

            return distinct;
        }
    }

    private sealed class Plan
    {
        public List<AssetPlan> Assets { get; } = [];

        public List<AlgorithmComponent> Algorithms { get; } = [];

        public static Plan Build(ScanResult result)
        {
            var plan = new Plan();
            var byPair = new Dictionary<(CryptoAlgorithm, string), AlgorithmComponent>();
            var number = 0;
            foreach (var asset in result.Assets)
            {
                var assetPlan = new AssetPlan(++number, asset);
                foreach (var use in asset.Algorithms)
                {
                    var key = (use.Algorithm, Primitive(use.Algorithm, use.Role));
                    if (!byPair.TryGetValue(key, out var component))
                    {
                        component = new AlgorithmComponent(plan.Algorithms.Count + 1, key.Item1, key.Item2);
                        byPair.Add(key, component);
                        plan.Algorithms.Add(component);
                    }

                    assetPlan.Uses.Add(component);
                }

                if (asset.Kind == CryptoAssetKind.Certificate)
                {
                    for (var i = 0; i < asset.Algorithms.Count; i++)
                    {
                        if (asset.Algorithms[i].Role == AlgorithmRole.PublicKey)
                        {
                            assetPlan.KeyUse = i;
                            break;
                        }
                    }
                }

                plan.Assets.Add(assetPlan);
            }

            return plan;
        }
    }
}

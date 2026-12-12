// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

using QDay.Core.Algorithms;
using QDay.Core.Milestones;
using QDay.Core.Model;
using QDay.Core.Scoring;

namespace QDay.Reporting;

/// <summary>
/// Writes a report as a SARIF 2.1.0 log (JSON, UTF-8 without a byte order mark, LF line ends, one line feed at the end).
/// </summary>
/// <remarks>
/// <para>
/// What a consumer must know. The log holds one run. Every finding is a result whose location is a logical location of the kind
/// <c>resource</c> (the name and the fully qualified name of the asset); there is no file location, because the findings are about
/// cloud resources and not about source files. The <c>level</c> of a result comes from the priority of the finding (Critical and High
/// give <c>error</c>, Medium gives <c>warning</c>, Low and Info give <c>note</c>) and <c>rank</c> is the score, from 0 to 100; the raw
/// score and everything else about the finding is in the <c>properties</c> of the result. The run lists all eight rules of
/// <see cref="FindingRules"/> in a fixed order, so the <c>ruleIndex</c> of a result does not depend on the report.
/// </para>
/// <para>
/// A report that only listed findings would make an estate that could not be read look clean. So the invocation says how the scan went.
/// <c>executionSuccessful</c> is true when the scan status is Complete or Partial and no scope failed; it is false for a scan that read
/// nothing and for a scan with a failed scope. <c>toolExecutionNotifications</c> holds, in this order, one summary (descriptor
/// <c>QDAY9001</c>) when anything was not covered, then one notification for each skipped resource (<c>QDAY9002</c>), each unresolved
/// target (<c>QDAY9003</c>) and each failed scope (<c>QDAY9004</c>). A notification of level <c>error</c> is written only when
/// <c>executionSuccessful</c> is false. A log without such notifications says that everything that was asked for was read; it still
/// covers only the kinds of resource the scanner supports.
/// </para>
/// <para>
/// The dated milestones that apply to the asset of a result are in its <c>properties</c>: <c>earliestMilestoneId</c> and <c>earliestMilestoneDate</c> (<c>yyyy-MM-dd</c>) for the earliest (it does not depend on today's date), and
/// <c>milestoneIds</c> for all of them, earliest first. They are left out when none applies. The run properties have <c>milestonesAsOf</c>, the date QDay's list was last updated, and <c>milestones</c>, every milestone with its title, scope (who it applies to), kind, date and sources, so that an ID in a result can be looked up.
/// The milestones are information; they change neither the level, nor the rank, nor any other value of a result.
/// </para>
/// <para>
/// The message texts the writer builds from data are cleaned for people and for viewers: control characters become spaces, characters that are
/// invisible by default become <c>?</c>, <c>{</c> and <c>}</c> are doubled (a viewer reads <c>{0}</c> as a placeholder) and <c>[</c> and <c>]</c>
/// become <c>(</c> and <c>)</c> (a viewer reads <c>[text](target)</c> as a link). Every other value, in the property bags, the names and the
/// identifiers, is written unchanged. An unpaired surrogate is written as U+FFFD. The file is pure ASCII: every other character is a
/// <c>\uXXXX</c> escape, so a parser gives the original text back and nothing invisible can hide in the file.
/// </para>
/// <para>
/// The log is written in pieces while the report is walked, and one element (a result with its property bags, a notification) is never
/// split, so the memory that is needed is that of the largest element, not of the report. The token is looked at between two elements
/// and before every write to the stream and before the flush.
/// </para>
/// <para>The output is a pure function of the report: the same report gives the same bytes.</para>
/// </remarks>
public sealed class SarifReportWriter : ReportWriter
{
    private const string Schema = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";

    // The notification descriptors: the index of each is its position in the array of the driver.
    private const string IncompleteId = "QDAY9001";
    private const string SkippedId = "QDAY9002";
    private const string UnresolvedId = "QDAY9003";
    private const string FailedScopeId = "QDAY9004";

    private static readonly (string Id, string Name, string Text, string Level)[] Notifications =
    [
        (IncompleteId, "ScanIncomplete", "The scan did not cover everything it was asked to cover", "warning"),
        (SkippedId, "ResourceSkipped", "A resource could not be read", "warning"),
        (UnresolvedId, "TargetUnresolved", "A scan target could not be resolved", "warning"),
        (FailedScopeId, "ScopeFailed", "An analyzer failed on a scope", "error"),
    ];

    /// <inheritdoc/>
    public override string Format => "sarif";

    /// <inheritdoc/>
    public override string DefaultFileName => "qday-report.sarif";

    /// <inheritdoc/>
    protected override async Task WriteCoreAsync(ScanReport report, Stream output, CancellationToken cancellationToken)
    {
        // The stream is touched only through ReportJson, whose Dispose never reaches it (see there).
        using var json = new ReportJson(output);
        var w = json.Writer;
        var result = report.Result;
        var succeeded = ScanFacts.Succeeded(result);

        w.WriteStartObject();
        w.WriteString("$schema", Schema);
        w.WriteString("version", "2.1.0");
        w.WriteStartArray("runs");
        w.WriteStartObject();

        w.WriteStartObject("tool");
        w.WriteStartObject("driver");
        WriteString(w, "name", report.ToolName);
        WriteString(w, "version", report.ToolVersion);
        w.WriteStartArray("rules");
        foreach (var rule in FindingRules.All)
        {
            WriteRule(w, rule);
        }

        w.WriteEndArray();
        w.WriteStartArray("notifications");
        foreach (var (id, name, text, level) in Notifications)
        {
            w.WriteStartObject();
            w.WriteString("id", id);
            w.WriteString("name", name);
            WriteText(w, "shortDescription", text);
            WriteLevel(w, "defaultConfiguration", level);
            w.WriteEndObject();
        }

        w.WriteEndArray();
        w.WriteEndObject();
        w.WriteEndObject();

        w.WriteStartArray("invocations");
        w.WriteStartObject();
        w.WriteBoolean("executionSuccessful", succeeded);
        w.WriteString("startTimeUtc", ReportText.UtcSeconds(result.StartedAt));
        w.WriteString("endTimeUtc", ReportText.UtcSeconds(result.CompletedAt));
        w.WriteStartArray("toolExecutionNotifications");
        await WriteNotificationsAsync(json, result, succeeded, cancellationToken).ConfigureAwait(false);
        w.WriteEndArray();
        w.WriteEndObject();
        w.WriteEndArray();

        w.WriteStartArray("results");
        foreach (var finding in result.Findings)
        {
            WriteResult(w, report, finding);
            await json.DrainIfNeededAsync(cancellationToken).ConfigureAwait(false);
        }

        w.WriteEndArray();

        w.WriteStartObject("properties");
        await WriteRunPropertiesAsync(json, result, cancellationToken).ConfigureAwait(false);
        w.WriteEndObject();

        w.WriteEndObject();
        w.WriteEndArray();
        w.WriteEndObject();

        await json.CompleteAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Makes a value fit for the text of a SARIF message: <see cref="ReportText.Visible"/>, then <c>{</c> and <c>}</c> doubled (a viewer reads
    /// <c>{0}</c> as a placeholder), then <c>[</c> and <c>]</c> replaced by <c>(</c> and <c>)</c> (a viewer reads <c>[text](target)</c> as a link).
    /// </summary>
    internal static string MessageText(string? value) =>
        ReportText.Visible(value)
            .Replace("{", "{{", StringComparison.Ordinal)
            .Replace("}", "}}", StringComparison.Ordinal)
            .Replace('[', '(')
            .Replace(']', ')');

    private static string Level(FindingPriority priority) => priority switch
    {
        FindingPriority.Critical or FindingPriority.High => "error",
        FindingPriority.Low or FindingPriority.Info => "note",
        _ => "warning",
    };

    private static string Count(int value) => value.ToString(CultureInfo.InvariantCulture);

    private static string ErrorCodeSentence(string? errorCode) =>
        string.IsNullOrEmpty(errorCode) ? string.Empty : " Error code: " + MessageText(errorCode) + ".";

    private static void WriteString(Utf8JsonWriter w, string name, string? value)
    {
        if (value is not null)
        {
            w.WriteString(name, value);
        }
    }

    private static void WriteText(Utf8JsonWriter w, string name, string text)
    {
        w.WriteStartObject(name);
        w.WriteString("text", text);
        w.WriteEndObject();
    }

    private static void WriteLevel(Utf8JsonWriter w, string name, string level)
    {
        w.WriteStartObject(name);
        w.WriteString("level", level);
        w.WriteEndObject();
    }

    private static void WriteRule(Utf8JsonWriter w, FindingRule rule)
    {
        w.WriteStartObject();
        w.WriteString("id", rule.Id);
        w.WriteString("name", rule.Name);
        WriteText(w, "shortDescription", rule.Title);
        WriteText(w, "fullDescription", rule.Description);
        WriteText(w, "help", rule.Guidance);
        WriteLevel(w, "defaultConfiguration", rule.Safety == QuantumSafety.Vulnerable ? "warning" : "note");
        w.WriteStartObject("properties");
        w.WriteStartArray("tags");
        w.WriteStringValue("security");
        w.WriteStringValue("cryptography");
        w.WriteStringValue("post-quantum");
        w.WriteEndArray();
        w.WriteString("quantumSafety", ReportText.EnumText(rule.Safety));
        w.WriteEndObject();
        w.WriteEndObject();
    }

    private static async Task WriteNotificationsAsync(ReportJson json, ScanResult result, bool succeeded, CancellationToken cancellationToken)
    {
        var w = json.Writer;
        var failedScopes = ScanFacts.FailedScopes(result);

        if (ScanFacts.IsIncomplete(result))
        {
            var counts = string.Concat(
                "Skipped resources: ",
                Count(result.Skipped.Count),
                ". Unresolved targets: ",
                Count(result.UnresolvedTargets.Count),
                ". Failed scopes: ",
                Count(failedScopes),
                ". ");
            var text = result.Status is ScanStatus.Complete or ScanStatus.Partial
                ? "The scan is incomplete. " + counts + "The findings cover only what could be read."
                : "The scan read nothing. " + counts + "The absence of findings says nothing about the estate.";
            WriteNotificationStart(w, 0, succeeded ? "warning" : "error", text);
            w.WriteEndObject();
            await json.DrainIfNeededAsync(cancellationToken).ConfigureAwait(false);
        }

        foreach (var skipped in result.Skipped)
        {
            var reason = ReportText.EnumText(skipped.Reason);
            WriteNotificationStart(
                w,
                1,
                "warning",
                "Skipped " + MessageText(skipped.ResourceType) + " '" + MessageText(skipped.ResourceId) + "': " + reason + "." + ErrorCodeSentence(skipped.ErrorCode));
            if (!string.IsNullOrEmpty(skipped.ResourceId))
            {
                w.WriteStartArray("locations");
                w.WriteStartObject();
                w.WriteStartArray("logicalLocations");
                w.WriteStartObject();
                w.WriteString("fullyQualifiedName", skipped.ResourceId);
                w.WriteString("kind", "resource");
                w.WriteEndObject();
                w.WriteEndArray();
                w.WriteEndObject();
                w.WriteEndArray();
            }

            w.WriteStartObject("properties");
            WriteString(w, "provider", skipped.ProviderName);
            WriteString(w, "resourceType", skipped.ResourceType);
            WriteString(w, "resourceId", skipped.ResourceId);
            w.WriteString("reason", reason);
            WriteString(w, "errorCode", skipped.ErrorCode);
            w.WriteEndObject();
            w.WriteEndObject();
            await json.DrainIfNeededAsync(cancellationToken).ConfigureAwait(false);
        }

        foreach (var target in result.UnresolvedTargets)
        {
            var reason = ReportText.EnumText(target.Reason);
            WriteNotificationStart(
                w,
                2,
                "warning",
                "Could not resolve " + MessageText(target.Kind) + " '" + MessageText(target.Id) + "': " + reason + "." + ErrorCodeSentence(target.ErrorCode));
            w.WriteStartObject("properties");
            WriteString(w, "provider", target.ProviderName);
            WriteString(w, "kind", target.Kind);
            WriteString(w, "id", target.Id);
            w.WriteString("reason", reason);
            WriteString(w, "errorCode", target.ErrorCode);
            w.WriteEndObject();
            w.WriteEndObject();
            await json.DrainIfNeededAsync(cancellationToken).ConfigureAwait(false);
        }

        foreach (var outcome in result.Scopes)
        {
            if (outcome.Status != ScopeStatus.Failed)
            {
                continue;
            }

            WriteNotificationStart(
                w,
                3,
                "error",
                "The analyzer " + MessageText(outcome.AnalyzerId) + " failed on " + MessageText(outcome.Scope.Kind) + " '" + MessageText(outcome.Scope.Id) + "'." + ErrorCodeSentence(outcome.ErrorCode));
            w.WriteStartObject("properties");
            WriteString(w, "provider", outcome.Scope.ProviderName);
            WriteString(w, "scopeKind", outcome.Scope.Kind);
            WriteString(w, "scopeId", outcome.Scope.Id);
            WriteString(w, "analyzer", outcome.AnalyzerId);
            WriteString(w, "errorCode", outcome.ErrorCode);
            w.WriteEndObject();
            w.WriteEndObject();
            await json.DrainIfNeededAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    // Writes the start of a notification up to and including its message; the caller adds what follows and ends the object.
    private static void WriteNotificationStart(Utf8JsonWriter w, int index, string level, string text)
    {
        w.WriteStartObject();
        w.WriteStartObject("descriptor");
        w.WriteString("id", Notifications[index].Id);
        w.WriteNumber("index", index);
        w.WriteEndObject();
        w.WriteString("level", level);
        WriteText(w, "message", text);
    }

    private static void WriteResult(Utf8JsonWriter w, ScanReport report, Finding finding)
    {
        var asset = report.FindAsset(finding.AssetId);
        var rule = FindingRules.Find(finding.RuleId);

        w.WriteStartObject();
        if (!string.IsNullOrEmpty(finding.RuleId))
        {
            w.WriteString("ruleId", finding.RuleId);
        }

        if (rule is not null)
        {
            w.WriteNumber("ruleIndex", IndexOf(rule));
        }

        w.WriteString("level", Level(finding.Priority));
        w.WriteNumber("rank", Math.Clamp(finding.Score, 0, 100));
        WriteText(w, "message", MessageText(FirstNotEmpty(finding.Description, finding.Title, finding.RuleId) ?? "Finding"));
        WriteResultLocation(w, finding, asset);

        if (!string.IsNullOrEmpty(finding.Id))
        {
            w.WriteStartObject("partialFingerprints");
            w.WriteString("qdayFindingId/v1", Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(finding.Id))));
            w.WriteEndObject();
        }

        w.WriteStartObject("properties");
        WriteString(w, "findingId", finding.Id);
        WriteString(w, "title", finding.Title);
        w.WriteString("priority", ReportText.EnumText(finding.Priority));
        w.WriteNumber("score", finding.Score);
        w.WriteString("quantumSafety", ReportText.EnumText(finding.Safety));
        w.WriteString("exposure", ReportText.EnumText(finding.Exposure));
        w.WriteString("remediability", ReportText.EnumText(finding.Remediability));
        WriteString(w, "algorithm", finding.Algorithm.Algorithm.Name);
        w.WriteString("algorithmRole", ReportText.EnumText(finding.Algorithm.Role));
        WriteString(w, "assetId", finding.AssetId);
        if (asset is not null)
        {
            WriteMilestones(w, asset);
            WriteAsset(w, asset);
        }

        if (asset?.Certificate is { } certificate)
        {
            w.WriteStartObject("certificate");
            WriteString(w, "subject", certificate.Subject);
            WriteString(w, "issuer", certificate.Issuer);
            WriteString(w, "serialNumber", certificate.SerialNumber);
            w.WriteString("notBefore", ReportText.UtcSeconds(certificate.NotBefore));
            w.WriteString("notAfter", ReportText.UtcSeconds(certificate.NotAfter));
            w.WriteBoolean("isCertificateAuthority", certificate.IsCertificateAuthority);
            WriteString(w, "sha256Thumbprint", certificate.Sha256Thumbprint);
            w.WriteEndObject();
        }

        if (finding.Factors.Count > 0)
        {
            w.WriteStartArray("factors");
            foreach (var factor in finding.Factors)
            {
                w.WriteStartObject();
                WriteString(w, "name", factor.Name);
                w.WriteNumber("points", factor.Points);
                WriteString(w, "reason", factor.Reason);
                w.WriteEndObject();
            }

            w.WriteEndArray();
        }

        w.WriteEndObject();
        w.WriteEndObject();
    }

    // The dated milestones of the asset: the next one, and all of them by ID, earliest first. Nothing is written when none applies.
    private static void WriteMilestones(Utf8JsonWriter w, CryptoAsset asset)
    {
        var milestones = asset.Milestones;
        if (milestones.Count == 0)
        {
            return;
        }

        w.WriteString("earliestMilestoneId", milestones[0].Id);
        w.WriteString("earliestMilestoneDate", ReportText.MilestoneDay(milestones[0]));
        w.WriteStartArray("milestoneIds");
        foreach (var milestone in milestones)
        {
            w.WriteStringValue(milestone.Id);
        }

        w.WriteEndArray();
    }

    private static int IndexOf(FindingRule rule)
    {
        for (var i = 0; i < FindingRules.All.Count; i++)
        {
            if (ReferenceEquals(FindingRules.All[i], rule))
            {
                return i;
            }
        }

        throw new InvalidOperationException("A rule of the catalog is not in the catalog.");
    }

    private static string? FirstNotEmpty(string? first, string? second, string? third) =>
        !string.IsNullOrEmpty(first) ? first : !string.IsNullOrEmpty(second) ? second : !string.IsNullOrEmpty(third) ? third : null;

    private static void WriteResultLocation(Utf8JsonWriter w, Finding finding, CryptoAsset? asset)
    {
        string? name = null;
        string? qualified;
        if (asset is null)
        {
            qualified = finding.AssetId;
        }
        else
        {
            name = asset.Name;
            qualified = !string.IsNullOrEmpty(asset.Location.ResourceId) ? asset.Location.ResourceId : asset.Id;
        }

        if (string.IsNullOrEmpty(name))
        {
            name = null;
        }

        if (string.IsNullOrEmpty(qualified))
        {
            qualified = null;
        }

        if (name is null && qualified is null)
        {
            return;
        }

        w.WriteStartArray("locations");
        w.WriteStartObject();
        w.WriteStartArray("logicalLocations");
        w.WriteStartObject();
        WriteString(w, "name", name);
        WriteString(w, "fullyQualifiedName", qualified);
        w.WriteString("kind", "resource");
        w.WriteEndObject();
        w.WriteEndArray();
        w.WriteEndObject();
        w.WriteEndArray();
    }

    private static void WriteAsset(Utf8JsonWriter w, CryptoAsset asset)
    {
        w.WriteStartObject("asset");
        WriteString(w, "name", asset.Name);
        w.WriteString("kind", ReportText.EnumText(asset.Kind));
        WriteString(w, "provider", asset.Location.ProviderId);
        WriteString(w, "resourceType", asset.Location.ResourceType);
        WriteString(w, "resourceId", asset.Location.ResourceId);
        WriteString(w, "parentResourceId", asset.Location.ParentResourceId);
        WriteString(w, "accountId", asset.Location.AccountId);
        WriteString(w, "scopeId", asset.Location.ScopeId);
        WriteString(w, "region", asset.Location.Region);
        if (asset.Properties.Count > 0)
        {
            // A dictionary is written as an array of { name, value }: a key is data and never becomes a property name.
            var entries = new KeyValuePair<string, string>[asset.Properties.Count];
            var count = 0;
            foreach (var entry in asset.Properties)
            {
                entries[count++] = entry;
            }

            Array.Sort(entries, static (a, b) => string.CompareOrdinal(a.Key, b.Key));
            w.WriteStartArray("properties");
            foreach (var (key, value) in entries)
            {
                w.WriteStartObject();
                WriteString(w, "name", key);
                WriteString(w, "value", value);
                w.WriteEndObject();
            }

            w.WriteEndArray();
        }

        w.WriteEndObject();
    }

    // Every milestone of the catalog, so that an ID in a result says who it applies to: the scope travels with the ID.
    private static void WriteMilestoneCatalog(Utf8JsonWriter w)
    {
        w.WriteStartArray("milestones");
        foreach (var milestone in MilestoneCatalog.All)
        {
            w.WriteStartObject();
            w.WriteString("id", milestone.Id);
            w.WriteString("title", milestone.Title);
            w.WriteString("scope", milestone.Scope);
            w.WriteString("kind", ReportText.EnumText(milestone.Kind));
            w.WriteString("date", ReportText.MilestoneDay(milestone));
            w.WriteStartArray("sources");
            foreach (var source in milestone.Sources)
            {
                w.WriteStartObject();
                w.WriteString("name", source.Name);
                w.WriteString("url", source.Url);
                w.WriteEndObject();
            }

            w.WriteEndArray();
            w.WriteEndObject();
        }

        w.WriteEndArray();
    }

    private static async Task WriteRunPropertiesAsync(ReportJson json, ScanResult result, CancellationToken cancellationToken)
    {
        var w = json.Writer;
        w.WriteString("scanStatus", ReportText.EnumText(result.Status));
        w.WriteNumber("assets", result.Assets.Count);
        w.WriteNumber("findings", result.Findings.Count);
        w.WriteNumber("skippedResources", result.Skipped.Count);
        w.WriteNumber("unresolvedTargets", result.UnresolvedTargets.Count);
        w.WriteNumber("failedScopes", ScanFacts.FailedScopes(result));
        w.WriteString("milestonesAsOf", ReportText.MilestoneAsOf());
        WriteMilestoneCatalog(w);

        w.WriteStartArray("scopes");
        foreach (var outcome in result.Scopes)
        {
            w.WriteStartObject();
            WriteString(w, "provider", outcome.Scope.ProviderName);
            WriteString(w, "kind", outcome.Scope.Kind);
            WriteString(w, "id", outcome.Scope.Id);
            WriteString(w, "displayName", outcome.Scope.DisplayName);
            WriteString(w, "accountId", outcome.Scope.AccountId);
            WriteString(w, "parentId", outcome.Scope.ParentId);
            WriteString(w, "analyzer", outcome.AnalyzerId);
            w.WriteString("status", ReportText.EnumText(outcome.Status));
            w.WriteNumber("resourcesExamined", outcome.ResourcesExamined);
            w.WriteNumber("resourcesSkipped", outcome.ResourcesSkipped);
            w.WriteNumber("assetsFound", outcome.AssetsFound);
            WriteString(w, "errorCode", outcome.ErrorCode);
            w.WriteEndObject();
            await json.DrainIfNeededAsync(cancellationToken).ConfigureAwait(false);
        }

        w.WriteEndArray();

        // One number for each public int property of ScoringWeights, named like the property, in the order of the class.
        // Written by hand: no reflection in a library that is trimmed.
        var weights = result.Weights;
        w.WriteStartObject("weights");
        w.WriteNumber("VulnerableAlgorithm", weights.VulnerableAlgorithm);
        w.WriteNumber("UnknownAlgorithm", weights.UnknownAlgorithm);
        w.WriteNumber("WeakenedAlgorithm", weights.WeakenedAlgorithm);
        w.WriteNumber("TransitionalAlgorithm", weights.TransitionalAlgorithm);
        w.WriteNumber("ConfidentialityExposure", weights.ConfidentialityExposure);
        w.WriteNumber("AuthenticationExposure", weights.AuthenticationExposure);
        w.WriteNumber("CertificateAuthority", weights.CertificateAuthority);
        w.WriteNumber("ValidBeyondHorizon", weights.ValidBeyondHorizon);
        w.WriteNumber("Expired", weights.Expired);
        w.WriteNumber("HorizonYear", weights.HorizonYear);
        w.WriteNumber("CriticalThreshold", weights.CriticalThreshold);
        w.WriteNumber("HighThreshold", weights.HighThreshold);
        w.WriteNumber("MediumThreshold", weights.MediumThreshold);
        w.WriteNumber("LowThreshold", weights.LowThreshold);
        w.WriteEndObject();
    }
}

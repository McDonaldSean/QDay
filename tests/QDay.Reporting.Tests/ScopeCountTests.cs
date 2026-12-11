// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;

using QDay.Core.Model;

namespace QDay.Reporting.Tests;

/// <summary>
/// A scan has one outcome for each (scope, analyzer) pair. Everything that is labelled as a number of scopes counts the distinct scopes
/// (provider name, kind and ID), so one subscription that two analyzers ran on is one scope, and a scope where any analyzer failed is one failed scope.
/// </summary>
public class ScopeCountTests
{
    private const string Certificates = "azure.keyvault.certificates";
    private const string Keys = "azure.keyvault.keys";

    private static ScopeOutcome Pair(string scopeId, string analyzer, ScopeStatus status = ScopeStatus.Completed) =>
        JsonTestSupport.Outcome(status, JsonTestSupport.Scope(scopeId, "Scope " + scopeId)) with { AnalyzerId = analyzer };

    private static ScanReport ReportOf(params ScopeOutcome[] outcomes) =>
        new(CsvTestSupport.Result() with { Status = ScanStatus.Partial, Scopes = outcomes }, "1.2.3");

    private static ScanReport OneScopeTwoAnalyzers() => ReportOf(Pair("/subscriptions/1", Certificates), Pair("/subscriptions/1", Keys));

    private static ScanReport TwoScopesTwoAnalyzersEach() =>
        ReportOf(Pair("/subscriptions/1", Certificates), Pair("/subscriptions/1", Keys), Pair("/subscriptions/2", Certificates), Pair("/subscriptions/2", Keys));

    [Fact]
    public void Distinct_scopes_counts_a_scope_once_for_every_analyzer_and_compares_ordinally()
    {
        Assert.Equal(1, ScanFacts.DistinctScopes(OneScopeTwoAnalyzers().Result));
        Assert.Equal(2, ScanFacts.DistinctScopes(TwoScopesTwoAnalyzersEach().Result));
        Assert.Equal(0, ScanFacts.DistinctScopes(ReportOf().Result));

        // Another ID, another case, another kind or another provider is another scope.
        var upper = JsonTestSupport.Scope("/SUBSCRIPTIONS/1", "x");
        var otherKind = JsonTestSupport.Scope("/subscriptions/1", "x") with { Kind = "vault" };
        var otherProvider = JsonTestSupport.Scope("/subscriptions/1", "x") with { ProviderName = "aws" };
        var result = ReportOf(
            Pair("/subscriptions/1", Certificates),
            JsonTestSupport.Outcome(ScopeStatus.Completed, upper),
            JsonTestSupport.Outcome(ScopeStatus.Completed, otherKind),
            JsonTestSupport.Outcome(ScopeStatus.Completed, otherProvider)).Result;
        Assert.Equal(4, ScanFacts.DistinctScopes(result));
    }

    [Fact]
    public void A_scope_where_one_of_two_analyzers_failed_is_one_failed_scope_and_where_both_failed_too()
    {
        var one = ReportOf(Pair("/subscriptions/1", Certificates, ScopeStatus.Failed), Pair("/subscriptions/1", Keys)).Result;
        var both = ReportOf(Pair("/subscriptions/1", Certificates, ScopeStatus.Failed), Pair("/subscriptions/1", Keys, ScopeStatus.Failed)).Result;
        var two = ReportOf(Pair("/subscriptions/1", Certificates, ScopeStatus.Failed), Pair("/subscriptions/1", Keys), Pair("/subscriptions/2", Certificates), Pair("/subscriptions/2", Keys, ScopeStatus.Failed)).Result;

        Assert.Equal(1, ScanFacts.FailedScopes(one));
        Assert.Equal(1, ScanFacts.FailedScopes(both));
        Assert.Equal(2, ScanFacts.FailedScopes(two));
        Assert.False(ScanFacts.Succeeded(one));
    }

    [Fact]
    public async Task The_markdown_report_says_scopes_scanned_in_distinct_scopes_and_keeps_one_row_for_each_pair()
    {
        var one = await MarkdownTestSupport.WriteTextAsync(OneScopeTwoAnalyzers());
        var two = await MarkdownTestSupport.WriteTextAsync(TwoScopesTwoAnalyzersEach());

        Assert.Contains("\n- Scopes scanned: 1\n", one, StringComparison.Ordinal);
        Assert.Contains("\n- Scopes scanned: 2\n", two, StringComparison.Ordinal);
        Assert.Equal(2, one.Split('\n').Count(line => line.StartsWith("| `Scope /subscriptions/1`", StringComparison.Ordinal)));
        Assert.Equal(4, two.Split('\n').Count(line => line.StartsWith("| `Scope /subscriptions/", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task The_html_report_says_scopes_scanned_in_distinct_scopes()
    {
        var one = await HtmlTestSupport.WriteHtmlAsync(OneScopeTwoAnalyzers());
        var two = await HtmlTestSupport.WriteHtmlAsync(TwoScopesTwoAnalyzersEach());

        Assert.Contains("<div class=\"tile\"><dt>Scopes scanned</dt><dd class=\"tv\">1</dd></div>", one, StringComparison.Ordinal);
        Assert.Contains("<div class=\"tile\"><dt>Scopes scanned</dt><dd class=\"tv\">2</dd></div>", two, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_html_report_says_one_scope_failed_when_two_analyzers_failed_on_it()
    {
        var report = ReportOf(Pair("/subscriptions/1", Certificates, ScopeStatus.Failed), Pair("/subscriptions/1", Keys, ScopeStatus.Failed));

        var html = await HtmlTestSupport.WriteHtmlAsync(report);

        Assert.Contains("1 scope failed", html, StringComparison.Ordinal);
        Assert.DoesNotContain("2 scopes failed", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_sarif_report_counts_failed_scopes_once_and_notifies_once_for_each_failed_pair()
    {
        var report = ReportOf(Pair("/subscriptions/1", Certificates, ScopeStatus.Failed), Pair("/subscriptions/1", Keys, ScopeStatus.Failed), Pair("/subscriptions/2", Certificates), Pair("/subscriptions/2", Keys));

        using var document = await SarifTestSupport.WriteAsync(report);

        var properties = SarifTestSupport.Run(document).GetProperty("properties");
        Assert.Equal(1, properties.GetProperty("failedScopes").GetInt32());
        Assert.Equal(4, properties.GetProperty("scopes").GetArrayLength());
        var notifications = SarifTestSupport.Notifications(document).EnumerateArray().ToArray();
        Assert.Equal(1, notifications.Count(n => n.GetProperty("message").GetProperty("text").GetString()!.Contains("Failed scopes: 1", StringComparison.Ordinal)));
        Assert.Equal(2, notifications.Count(n => n.GetProperty("message").GetProperty("text").GetString()!.StartsWith("The analyzer ", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task The_sarif_report_of_a_scope_where_one_of_two_analyzers_failed_has_one_failed_scope()
    {
        var report = ReportOf(Pair("/subscriptions/1", Certificates), Pair("/subscriptions/1", Keys, ScopeStatus.Failed));

        using var document = await SarifTestSupport.WriteAsync(report);

        Assert.Equal(1, SarifTestSupport.Run(document).GetProperty("properties").GetProperty("failedScopes").GetInt32());
    }

    [Fact]
    public async Task The_cyclonedx_report_lists_a_failed_scope_once_however_many_analyzers_failed_on_it()
    {
        var report = ReportOf(Pair("/subscriptions/1", Certificates, ScopeStatus.Failed), Pair("/subscriptions/1", Keys, ScopeStatus.Failed), Pair("/subscriptions/2", Keys, ScopeStatus.Failed));

        using var document = await CycloneDxTestSupport.WriteAsync(report);

        var failed = document.RootElement.GetProperty("metadata").GetProperty("properties").EnumerateArray()
            .Where(p => p.GetProperty("name").GetString() == "qday:scan:failedScope")
            .Select(p => p.GetProperty("value").GetString())
            .ToArray();
        Assert.Equal(["/subscriptions/1", "/subscriptions/2"], failed);
        Assert.Equal(JsonValueKind.Object, document.RootElement.GetProperty("metadata").ValueKind);
    }
}

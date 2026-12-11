// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net;

using Azure;

using Microsoft.Extensions.Logging;

using QDay.Azure.Internal;
using QDay.Core.Model;
using QDay.Core.Scanning;

using static QDay.Azure.Tests.EngineTestHelpers;

namespace QDay.Azure.Tests;

/// <summary>Section 11.2 and 19.2 and 19.3: how <see cref="AzureScanProvider"/> turns targets into scopes, and what it reports when a target cannot be resolved.</summary>
public class ScopeResolutionTests
{
    private const string Marker = "SECRET-BODY-MARKER";
    private const string NextPage = "https://management.azure.com/subscriptions?api-version=2022-12-01&$skiptoken=page2";

    private static bool IsSecondPage(RecordedRequest request) => IsSubscriptionList(request) && request.Url.Query.Contains("skiptoken", StringComparison.Ordinal);

    private static async Task<List<ScanScope>> ResolveAsync(AzureScanProvider provider, ScopeResolutionContext context, CancellationToken cancellationToken = default)
    {
        var scopes = new List<ScanScope>();
        await foreach (var scope in provider.ResolveScopesAsync(context, cancellationToken).WithCancellation(cancellationToken))
        {
            scopes.Add(scope);
        }

        return scopes;
    }

    private static AzureScanProvider ProviderFor(AzureTestHarness harness, params AzureScanTarget[] targets) =>
        harness.CreateProvider(configureOptions: options =>
        {
            foreach (var target in targets)
            {
                options.Targets.Add(target);
            }
        });

    [Fact]
    public async Task All_subscriptions_gives_one_scope_per_subscription_with_its_name_and_tenant()
    {
        using var harness = new AzureTestHarness();
        var provider = harness.CreateProvider();
        var context = new ScopeResolutionContext();

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        var scope = Assert.Single(scopes);
        Assert.Equal(("azure", "subscription", "/subscriptions/" + Subscription, "QDay Fixture Subscription", CertificateFixtures.TenantId, (string?)null), (scope.ProviderName, scope.Kind, scope.Id, scope.DisplayName, scope.AccountId, scope.ParentId));
        Assert.Empty(context.UnresolvedTargets);
        harness.AssertNoUnmatched();
    }

    [Fact]
    public async Task The_provider_name_is_the_name_in_every_scope_and_unresolved_target()
    {
        using var harness = new AzureTestHarness();
        var provider = harness.CreateProvider(configureOptions: options =>
        {
            options.ProviderName = "azure-prod";
            options.Targets.Add(AzureScanTarget.Subscription(Subscription));
            options.Targets.Add(AzureScanTarget.Subscription(MissingSubscription));
        });
        var context = new ScopeResolutionContext();

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        Assert.Equal("azure", provider.Id);
        Assert.Equal("azure-prod", provider.Name);
        Assert.Equal("azure-prod", Assert.Single(scopes).ProviderName);
        Assert.Equal("azure-prod", Assert.Single(context.UnresolvedTargets).ProviderName);
    }

    [Fact]
    public async Task One_subscription_gives_one_scope()
    {
        using var harness = new AzureTestHarness();
        var provider = ProviderFor(harness, AzureScanTarget.Subscription(Subscription));
        var context = new ScopeResolutionContext();

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        var scope = Assert.Single(scopes);
        Assert.Equal(("/subscriptions/" + Subscription, "QDay Fixture Subscription", CertificateFixtures.TenantId), (scope.Id, scope.DisplayName, scope.AccountId));
        Assert.Empty(context.UnresolvedTargets);
        Assert.DoesNotContain(harness.Handler.Requests, IsGraph);
    }

    [Fact]
    public async Task The_scope_of_a_subscription_target_is_built_from_the_target_and_not_from_the_answer()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(
            request => IsSubscriptionGet(request, Subscription),
            _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, SubscriptionEntry("00000000-0000-0000-0000-000000000009", "Another subscription")));
        var provider = ProviderFor(harness, AzureScanTarget.Subscription(Subscription));
        var context = new ScopeResolutionContext();

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        var scope = Assert.Single(scopes);
        Assert.Equal("/subscriptions/" + Subscription, scope.Id);
        Assert.Equal("Another subscription", scope.DisplayName);
    }

    [Fact]
    public async Task A_subscription_that_does_not_exist_is_an_unresolved_target_not_found()
    {
        using var harness = new AzureTestHarness();
        var provider = ProviderFor(harness, AzureScanTarget.Subscription(MissingSubscription));
        var context = new ScopeResolutionContext();

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        Assert.Empty(scopes);
        var unresolved = Assert.Single(context.UnresolvedTargets);
        Assert.Equal(("azure", "subscription", MissingSubscription, SkipReason.NotFound, "SubscriptionNotFound"), (unresolved.ProviderName, unresolved.Kind, unresolved.Id, unresolved.Reason, unresolved.ErrorCode));
    }

    [Fact]
    public async Task A_management_group_gives_a_scope_for_each_subscription_with_the_management_group_as_its_parent()
    {
        using var harness = new AzureTestHarness();
        var provider = ProviderFor(harness, AzureScanTarget.ManagementGroup(ManagementGroup));
        var context = new ScopeResolutionContext();

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        var scope = Assert.Single(scopes);
        Assert.Equal(
            ("subscription", "/subscriptions/" + Subscription, "QDay Fixture Subscription", CertificateFixtures.TenantId, "/providers/Microsoft.Management/managementGroups/" + ManagementGroup),
            (scope.Kind, scope.Id, scope.DisplayName, scope.AccountId, scope.ParentId));
        Assert.Empty(context.UnresolvedTargets);
    }

    [Fact]
    public async Task A_management_group_that_does_not_exist_is_an_unresolved_target_not_found()
    {
        using var harness = new AzureTestHarness();
        var provider = ProviderFor(harness, AzureScanTarget.ManagementGroup(MissingManagementGroup));
        var context = new ScopeResolutionContext();

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        Assert.Empty(scopes);
        var unresolved = Assert.Single(context.UnresolvedTargets);
        Assert.Equal(("management-group", MissingManagementGroup, SkipReason.NotFound, "ManagementGroupsNotFoundInTenant"), (unresolved.Kind, unresolved.Id, unresolved.Reason, unresolved.ErrorCode));
    }

    [Fact]
    public async Task A_vault_target_gives_a_vault_scope_and_sends_no_request()
    {
        using var harness = new AzureTestHarness();
        var provider = ProviderFor(harness, AzureScanTarget.KeyVault(CertificateFixtures.MainVaultUri));
        var context = new ScopeResolutionContext();

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        var scope = Assert.Single(scopes);
        Assert.Equal(("azure", "vault", "https://kv-qday-main.vault.azure.net", "kv-qday-main", (string?)null, (string?)null), (scope.ProviderName, scope.Kind, scope.Id, scope.DisplayName, scope.AccountId, scope.ParentId));
        Assert.Empty(harness.Handler.Requests);
        Assert.Empty(context.UnresolvedTargets);
    }

    [Fact]
    public async Task A_scope_that_two_targets_give_is_yielded_once_and_the_first_wins()
    {
        using var harness = new AzureTestHarness();
        var provider = ProviderFor(harness, AzureScanTarget.ManagementGroup(ManagementGroup), AzureScanTarget.Subscription(Subscription), AzureScanTarget.AllSubscriptions);
        var context = new ScopeResolutionContext();

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        // The management group came first, so its scope (with the parent) is the one that was kept.
        var scope = Assert.Single(scopes);
        Assert.Equal("/providers/Microsoft.Management/managementGroups/" + ManagementGroup, scope.ParentId);
    }

    [Fact]
    public async Task An_empty_list_of_subscriptions_is_an_unresolved_target_with_no_subscriptions()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsSubscriptionList, _ => SubscriptionListAnswer([]));
        var provider = harness.CreateProvider();
        var context = new ScopeResolutionContext();

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        Assert.Empty(scopes);
        var unresolved = Assert.Single(context.UnresolvedTargets);
        Assert.Equal(("azure", "all-subscriptions", "*", SkipReason.NotFound, "NoSubscriptions"), (unresolved.ProviderName, unresolved.Kind, unresolved.Id, unresolved.Reason, unresolved.ErrorCode));
    }

    // 19.3: a list that fails after it gave some subscriptions still yields them, and the target is unresolved as well.
    [Fact]
    public async Task A_subscription_list_whose_second_page_fails_yields_the_scopes_of_the_first_page_and_one_unresolved_target()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(request => IsSubscriptionList(request) && !IsSecondPage(request), _ => SubscriptionListAnswer([SubscriptionEntry(Subscription)], NextPage));
        harness.Handler.Override(IsSecondPage, _ => CertificateFixtures.ServiceError(HttpStatusCode.InternalServerError, "InternalError"));
        var provider = harness.CreateProvider();
        var context = new ScopeResolutionContext();

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        Assert.Equal("/subscriptions/" + Subscription, Assert.Single(scopes).Id);
        var unresolved = Assert.Single(context.UnresolvedTargets);
        Assert.Equal(("all-subscriptions", "*", SkipReason.Error, "InternalError"), (unresolved.Kind, unresolved.Id, unresolved.Reason, unresolved.ErrorCode));
    }

    [Fact]
    public async Task A_subscription_list_that_links_to_itself_ends_with_the_scopes_it_gave_and_one_unresolved_target()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsSubscriptionList, _ => SubscriptionListAnswer([SubscriptionEntry(Subscription)], NextPage));
        var provider = harness.CreateProvider();
        var context = new ScopeResolutionContext();

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        Assert.Equal("/subscriptions/" + Subscription, Assert.Single(scopes).Id);
        var unresolved = Assert.Single(context.UnresolvedTargets);
        Assert.Equal((SkipReason.Error, "RepeatedPagingLink"), (unresolved.Reason, unresolved.ErrorCode));

        // The first page, the second page (which links to itself), and then the repeated link is recognised: three requests at most, no endless walk.
        Assert.True(harness.Handler.Requests.Count(IsSubscriptionList) <= 3);
    }

    [Fact]
    public async Task An_unreadable_subscription_list_is_an_unresolved_target_with_unreadable_response()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsSubscriptionList, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "<html>" + Marker + "</html>"));
        var provider = harness.CreateProvider();
        var context = new ScopeResolutionContext();

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        Assert.Empty(scopes);
        var unresolved = Assert.Single(context.UnresolvedTargets);
        Assert.Equal(("all-subscriptions", "*", SkipReason.Error, "UnreadableResponse"), (unresolved.Kind, unresolved.Id, unresolved.Reason, unresolved.ErrorCode));
    }

    [Fact]
    public async Task An_unreadable_subscription_answer_is_an_unresolved_target_with_unreadable_response()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(request => IsSubscriptionGet(request, Subscription), _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "[" + Marker + "]"));
        var provider = ProviderFor(harness, AzureScanTarget.Subscription(Subscription));
        var context = new ScopeResolutionContext();

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        Assert.Empty(scopes);
        var unresolved = Assert.Single(context.UnresolvedTargets);
        Assert.Equal(("subscription", Subscription, SkipReason.Error, "UnreadableResponse"), (unresolved.Kind, unresolved.Id, unresolved.Reason, unresolved.ErrorCode));
    }

    [Fact]
    public async Task An_unreadable_management_group_answer_is_an_unresolved_target_with_unreadable_response()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsSubscriptionQuery, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{\"totalRecords\":1,\"count\":1,\"data\":5,\"facets\":[],\"resultTruncated\":\"false\"}"));
        var provider = ProviderFor(harness, AzureScanTarget.ManagementGroup(ManagementGroup));
        var context = new ScopeResolutionContext();

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        Assert.Empty(scopes);
        var unresolved = Assert.Single(context.UnresolvedTargets);
        Assert.Equal(("management-group", ManagementGroup, SkipReason.Error, "UnreadableResponse"), (unresolved.Kind, unresolved.Id, unresolved.Reason, unresolved.ErrorCode));
    }

    [Fact]
    public async Task A_display_name_with_a_control_character_becomes_null_and_one_that_is_too_long_too()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(
            IsSubscriptionList,
            _ => SubscriptionListAnswer(
            [
                SubscriptionEntry("11111111-1111-1111-1111-111111111111", "Bad\\u001b[31mName"),
                SubscriptionEntry("00000000-0000-0000-0000-000000000002", new string('x', 2049)),
                SubscriptionEntry("00000000-0000-0000-0000-000000000003", new string('y', 2048)),
            ]));
        var provider = harness.CreateProvider();
        var context = new ScopeResolutionContext();

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        Assert.Equal(3, scopes.Count);
        Assert.Null(scopes[0].DisplayName);
        Assert.Null(scopes[1].DisplayName);
        Assert.Equal(new string('y', 2048), scopes[2].DisplayName);
    }

    [Fact]
    public async Task A_list_entry_whose_id_is_not_a_guid_is_dropped_and_counted()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(
            IsSubscriptionList,
            _ => SubscriptionListAnswer(
            [
                SubscriptionEntry("not-a-guid"),
                SubscriptionEntry("{11111111-1111-1111-1111-111111111111}"),
                SubscriptionEntry(Subscription),
            ]));
        var logs = new ListLoggerFactory();
        var provider = harness.CreateProvider();
        var context = new ScopeResolutionContext(logs.CreateLogger("test"));

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        Assert.Equal("/subscriptions/" + Subscription, Assert.Single(scopes).Id);
        var warning = Assert.Single(logs.Entries, entry => entry.Level == LogLevel.Warning);

        // The entries of the list are Resource Manager's: the line says so, and has an event ID of its own.
        Assert.Equal((113, "Resource Manager listed 2 subscription(s) that could not be used and were dropped."), (warning.EventId, warning.Message));
    }

    [Fact]
    public async Task The_tenant_of_a_subscription_is_a_lower_case_guid_or_null()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(
            IsSubscriptionList,
            _ => SubscriptionListAnswer(
            [
                SubscriptionEntry("11111111-1111-1111-1111-111111111111", tenantId: "00000000-0000-0000-0000-0000000000AB"),
                SubscriptionEntry("00000000-0000-0000-0000-000000000002", tenantId: null),
            ]));
        var provider = harness.CreateProvider();

        var scopes = await ResolveAsync(provider, new ScopeResolutionContext(), TestContext.Current.CancellationToken);

        Assert.Equal("00000000-0000-0000-0000-0000000000ab", scopes[0].AccountId);
        Assert.Null(scopes[1].AccountId);
    }

    // 19.3: the rows of a truncated management-group answer are scopes, and the target is unresolved as well.
    [Fact]
    public async Task A_truncated_management_group_answer_yields_the_scopes_of_its_rows_and_is_also_reported_as_unresolved()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsSubscriptionQuery, _ => GraphAnswer([SubscriptionRow(Subscription)], truncated: true));
        var provider = ProviderFor(harness, AzureScanTarget.ManagementGroup(ManagementGroup));
        var context = new ScopeResolutionContext();

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        Assert.Equal("/subscriptions/" + Subscription, Assert.Single(scopes).Id);
        var unresolved = Assert.Single(context.UnresolvedTargets);
        Assert.Equal(("management-group", ManagementGroup, SkipReason.Error, "ResultTruncated"), (unresolved.Kind, unresolved.Id, unresolved.Reason, unresolved.ErrorCode));
    }

    [Fact]
    public async Task A_management_group_row_without_a_guid_subscription_is_dropped_and_counted()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsSubscriptionQuery, _ => GraphAnswer([SubscriptionRow("not-a-guid"), SubscriptionRow(Subscription)]));
        var logs = new ListLoggerFactory();
        var provider = ProviderFor(harness, AzureScanTarget.ManagementGroup(ManagementGroup));

        var scopes = await ResolveAsync(provider, new ScopeResolutionContext(logs.CreateLogger("test")), TestContext.Current.CancellationToken);

        Assert.Single(scopes);

        // The rows of a management group are Resource Graph's: the line is the old one, with the old event ID.
        var warning = Assert.Single(logs.Entries, entry => entry.Level == LogLevel.Warning);
        Assert.Equal((112, "Resource Graph returned 1 row(s) that could not be used and were dropped."), (warning.EventId, warning.Message));
    }

    [Fact]
    public async Task The_number_of_resolved_subscriptions_is_logged_at_information()
    {
        using var harness = new AzureTestHarness();
        var logs = new ListLoggerFactory();
        var provider = harness.CreateProvider();

        await ResolveAsync(provider, new ScopeResolutionContext(logs.CreateLogger("test")), TestContext.Current.CancellationToken);

        var line = Assert.Single(logs.Entries, entry => entry.Level == LogLevel.Information);
        Assert.Equal("Resolved 1 subscription(s).", line.Message);
    }

    // 19.3: the subscriptions of the scopes that were yielded are registered in the run cache in a finally. The second target throws something that is not mapped: resolution
    // ends with an exception, and the two subscriptions that were yielded before must still be registered, so that one query names both.
    [Fact]
    public async Task The_subscriptions_that_were_yielded_are_registered_also_when_resolution_ends_with_an_exception()
    {
        const string Second = "00000000-0000-0000-0000-000000000002";
        using var harness = new AzureTestHarness();
        harness.Handler.Override(request => IsSubscriptionGet(request, Second), _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, SubscriptionEntry(Second)));
        harness.Handler.Override(IsSubscriptionQuery, _ => throw new NotSupportedException("A bug."));
        harness.Handler.Override(IsVaultQuery, _ => GraphAnswer([]));
        var provider = ProviderFor(harness, AzureScanTarget.Subscription(Subscription), AzureScanTarget.Subscription(Second), AzureScanTarget.ManagementGroup(ManagementGroup));
        var state = new ScanRunState();
        var context = new ScopeResolutionContext(runState: state);

        await Assert.ThrowsAsync<NotSupportedException>(() => ResolveAsync(provider, context, TestContext.Current.CancellationToken));

        // The analyzer of the run now asks for the vaults of the first subscription: the one query names both subscriptions.
        var analyzerContext = new AnalyzerContext(new ScanScope { ProviderName = "azure", Kind = "subscription", Id = "/subscriptions/" + Subscription }, runState: state);
        await provider.Analyzers[0].AnalyzeAsync(analyzerContext, TestContext.Current.CancellationToken);

        var query = Assert.Single(harness.Handler.Requests, IsVaultQuery);
        Assert.Contains(Subscription, query.Body, StringComparison.Ordinal);
        Assert.Contains(Second, query.Body, StringComparison.Ordinal);
    }

    // The scope ID of an entry of the list is built from the normalised ID (lower case), not from the text as the service gave it.
    [Fact]
    public async Task An_upper_case_subscription_id_in_the_list_gives_a_lower_case_scope_id()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsSubscriptionList, _ => SubscriptionListAnswer([SubscriptionEntry("00000000-0000-0000-0000-0000000000AB")]));
        var provider = harness.CreateProvider();

        var scopes = await ResolveAsync(provider, new ScopeResolutionContext(), TestContext.Current.CancellationToken);

        Assert.Equal("/subscriptions/00000000-0000-0000-0000-0000000000ab", Assert.Single(scopes).Id);
    }

    // The tenant of a row of a management group is a lower-case GUID, like the tenant of an entry of the list.
    [Fact]
    public async Task The_tenant_of_a_management_group_row_is_a_lower_case_guid()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsSubscriptionQuery, _ => GraphAnswer([SubscriptionRow(Subscription).Replace(CertificateFixtures.TenantId, "00000000-0000-0000-0000-0000000000AB", StringComparison.Ordinal)]));
        var provider = ProviderFor(harness, AzureScanTarget.ManagementGroup(ManagementGroup));

        var scopes = await ResolveAsync(provider, new ScopeResolutionContext(), TestContext.Current.CancellationToken);

        Assert.Equal("00000000-0000-0000-0000-0000000000ab", Assert.Single(scopes).AccountId);
    }

    // The log line counts the subscriptions that were resolved, not the scopes: a vault target is a scope and not a subscription.
    [Fact]
    public async Task The_resolved_count_counts_subscriptions_and_not_vault_scopes()
    {
        using var harness = new AzureTestHarness();
        var logs = new ListLoggerFactory();
        var provider = ProviderFor(harness, AzureScanTarget.Subscription(Subscription), AzureScanTarget.KeyVault(CertificateFixtures.MainVaultUri));

        var scopes = await ResolveAsync(provider, new ScopeResolutionContext(logs.CreateLogger("test")), TestContext.Current.CancellationToken);

        Assert.Equal(2, scopes.Count);
        Assert.Equal("Resolved 1 subscription(s).", Assert.Single(logs.Entries, entry => entry.Level == LogLevel.Information).Message);
    }

    // A2: a null entry in the list makes the SDK throw a NullReferenceException out of the page call. For a call that holds only SDK code that is an answer that cannot be read.
    [Fact]
    public async Task A_null_entry_in_the_first_page_of_the_subscription_list_is_an_unresolved_target_with_unreadable_response()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsSubscriptionList, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{\"value\":[null]}"));
        var provider = harness.CreateProvider();
        var context = new ScopeResolutionContext();

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        Assert.Empty(scopes);
        var unresolved = Assert.Single(context.UnresolvedTargets);
        Assert.Equal(("all-subscriptions", "*", SkipReason.Error, "UnreadableResponse"), (unresolved.Kind, unresolved.Id, unresolved.Reason, unresolved.ErrorCode));
    }

    // A page that cannot be read leaves a trace: one line with the type name of the exception, and nothing else of it.
    [Fact]
    public async Task A_null_entry_in_the_list_writes_one_line_that_names_the_type_of_the_exception()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsSubscriptionList, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{\"value\":[null]}"));
        var logs = new ListLoggerFactory();
        var provider = harness.CreateProvider();
        var context = new ScopeResolutionContext(logs.CreateLogger("test"));

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        Assert.Empty(scopes);
        var unresolved = Assert.Single(context.UnresolvedTargets);
        Assert.Equal(("all-subscriptions", "*", SkipReason.Error, "UnreadableResponse"), (unresolved.Kind, unresolved.Id, unresolved.Reason, unresolved.ErrorCode));
        var line = Assert.Single(logs.Entries, entry => entry.EventId == 114);
        Assert.Equal(
            (LogLevel.Warning, "The list of subscriptions could not be read: a NullReferenceException was thrown while a page was read. The page is taken as an answer that cannot be read."),
            (line.Level, line.Message));
    }

    [Fact]
    public async Task A_list_that_can_be_read_writes_no_line_about_an_unreadable_page()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsSubscriptionList, _ => SubscriptionListAnswer([SubscriptionEntry(Subscription)]));
        var logs = new ListLoggerFactory();
        var provider = harness.CreateProvider();
        var context = new ScopeResolutionContext(logs.CreateLogger("test"));

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        Assert.Single(scopes);
        Assert.DoesNotContain(logs.Entries, entry => entry.EventId == 114);
    }

    [Fact]
    public async Task A_null_entry_in_the_second_page_keeps_the_scopes_of_the_first_page_and_gives_one_unresolved_target()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(request => IsSubscriptionList(request) && !IsSecondPage(request), _ => SubscriptionListAnswer([SubscriptionEntry(Subscription)], NextPage));
        harness.Handler.Override(IsSecondPage, _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "{\"value\":[null]}"));
        var provider = harness.CreateProvider();
        var context = new ScopeResolutionContext();

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        Assert.Equal("/subscriptions/" + Subscription, Assert.Single(scopes).Id);
        var unresolved = Assert.Single(context.UnresolvedTargets);
        Assert.Equal(("all-subscriptions", "*", SkipReason.Error, "UnreadableResponse"), (unresolved.Kind, unresolved.Id, unresolved.Reason, unresolved.ErrorCode));
    }

    // A2: a call that holds QDay's own code (the query of a management group) does not take a NullReferenceException for an answer that cannot be read: a bug of QDay surfaces.
    [Fact]
    public async Task A_null_reference_in_the_query_of_a_management_group_surfaces_and_is_not_an_unresolved_target()
    {
        using var harness = new AzureTestHarness();
        var bug = TestFailures.NullReference();
        harness.Handler.Override(IsSubscriptionQuery, _ => throw bug);
        var provider = ProviderFor(harness, AzureScanTarget.ManagementGroup(ManagementGroup));
        var context = new ScopeResolutionContext();

        var thrown = await Assert.ThrowsAsync<NullReferenceException>(() => ResolveAsync(provider, context, TestContext.Current.CancellationToken));

        Assert.Same(bug, thrown);
        Assert.Empty(context.UnresolvedTargets);
    }

    // A3, the list of subscriptions: entries that came and were all dropped are not "no subscriptions"; something came and could not be used, and the result says so.
    [Fact]
    public async Task A_subscription_list_whose_entries_were_all_dropped_is_an_unresolved_target_with_unreadable_response_and_the_log_names_resource_manager()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsSubscriptionList, _ => SubscriptionListAnswer([SubscriptionEntry("not-a-guid"), SubscriptionEntry("{11111111-1111-1111-1111-111111111111}")]));
        var logs = new ListLoggerFactory();
        var provider = harness.CreateProvider();
        var context = new ScopeResolutionContext(logs.CreateLogger("test"));

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        Assert.Empty(scopes);
        var unresolved = Assert.Single(context.UnresolvedTargets);
        Assert.Equal(("all-subscriptions", "*", SkipReason.Error, "UnreadableResponse"), (unresolved.Kind, unresolved.Id, unresolved.Reason, unresolved.ErrorCode));
        var warning = Assert.Single(logs.Entries, entry => entry.Level == LogLevel.Warning);
        Assert.Equal((113, "Resource Manager listed 2 subscription(s) that could not be used and were dropped."), (warning.EventId, warning.Message));
    }

    [Fact]
    public async Task A_subscription_list_of_which_some_entries_were_dropped_yields_the_others_and_has_no_unresolved_target()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsSubscriptionList, _ => SubscriptionListAnswer([SubscriptionEntry("not-a-guid"), SubscriptionEntry(Subscription)]));
        var provider = harness.CreateProvider();
        var context = new ScopeResolutionContext();

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        Assert.Equal("/subscriptions/" + Subscription, Assert.Single(scopes).Id);
        Assert.Empty(context.UnresolvedTargets);
    }

    // GAP: the template of the line about dropped list entries names its value {Count}: a log pipeline that indexes by property name sees it.
    [Fact]
    public async Task The_line_about_dropped_list_entries_carries_the_count_under_the_name_Count()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsSubscriptionList, _ => SubscriptionListAnswer([SubscriptionEntry("not-a-guid"), SubscriptionEntry(Subscription)]));
        var logger = new StateRecordingLogger();
        var provider = harness.CreateProvider();

        await ResolveAsync(provider, new ScopeResolutionContext(logger), TestContext.Current.CancellationToken);

        var state = Assert.Single(logger.States, entry => entry.Level == LogLevel.Warning).State;
        Assert.Contains(state, pair => pair.Key == "Count" && Equals(pair.Value, 1));
    }

    private sealed class StateRecordingLogger : ILogger
    {
        private readonly List<(LogLevel Level, List<KeyValuePair<string, object?>> State)> _states = [];

        public IReadOnlyList<(LogLevel Level, List<KeyValuePair<string, object?>> State)> States => _states;

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (state is IEnumerable<KeyValuePair<string, object?>> pairs)
            {
                _states.Add((logLevel, [.. pairs]));
            }
        }
    }

    // A3, the management group.
    [Fact]
    public async Task A_management_group_that_gave_no_row_is_an_unresolved_target_with_no_subscriptions()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsSubscriptionQuery, _ => GraphAnswer([]));
        var provider = ProviderFor(harness, AzureScanTarget.ManagementGroup(ManagementGroup));
        var context = new ScopeResolutionContext();

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        Assert.Empty(scopes);
        var unresolved = Assert.Single(context.UnresolvedTargets);
        Assert.Equal(("management-group", ManagementGroup, SkipReason.NotFound, "NoSubscriptions"), (unresolved.Kind, unresolved.Id, unresolved.Reason, unresolved.ErrorCode));
    }

    [Fact]
    public async Task A_management_group_whose_rows_were_all_dropped_is_an_unresolved_target_with_unreadable_response_and_the_log_names_resource_graph()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsSubscriptionQuery, _ => GraphAnswer([SubscriptionRow("not-a-guid"), SubscriptionRow("also-not-a-guid")]));
        var logs = new ListLoggerFactory();
        var provider = ProviderFor(harness, AzureScanTarget.ManagementGroup(ManagementGroup));
        var context = new ScopeResolutionContext(logs.CreateLogger("test"));

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        Assert.Empty(scopes);
        var unresolved = Assert.Single(context.UnresolvedTargets);
        Assert.Equal(("management-group", ManagementGroup, SkipReason.Error, "UnreadableResponse"), (unresolved.Kind, unresolved.Id, unresolved.Reason, unresolved.ErrorCode));
        var warning = Assert.Single(logs.Entries, entry => entry.Level == LogLevel.Warning);
        Assert.Equal((112, "Resource Graph returned 2 row(s) that could not be used and were dropped."), (warning.EventId, warning.Message));
    }

    [Fact]
    public async Task A_truncated_management_group_answer_whose_rows_were_all_dropped_is_reported_as_truncated_and_only_so()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsSubscriptionQuery, _ => GraphAnswer([SubscriptionRow("not-a-guid")], truncated: true));
        var provider = ProviderFor(harness, AzureScanTarget.ManagementGroup(ManagementGroup));
        var context = new ScopeResolutionContext();

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        Assert.Empty(scopes);
        var unresolved = Assert.Single(context.UnresolvedTargets);
        Assert.Equal((SkipReason.Error, "ResultTruncated"), (unresolved.Reason, unresolved.ErrorCode));
    }

    [Fact]
    public async Task A_truncated_management_group_answer_with_no_row_is_reported_as_truncated_and_not_as_no_subscriptions()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsSubscriptionQuery, _ => GraphAnswer([], truncated: true));
        var provider = ProviderFor(harness, AzureScanTarget.ManagementGroup(ManagementGroup));
        var context = new ScopeResolutionContext();

        await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        var unresolved = Assert.Single(context.UnresolvedTargets);
        Assert.Equal((SkipReason.Error, "ResultTruncated"), (unresolved.Reason, unresolved.ErrorCode));
    }

    [Fact]
    public async Task A_management_group_of_which_some_rows_were_dropped_yields_the_others_and_has_no_unresolved_target()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsSubscriptionQuery, _ => GraphAnswer([SubscriptionRow("not-a-guid"), SubscriptionRow(Subscription)]));
        var provider = ProviderFor(harness, AzureScanTarget.ManagementGroup(ManagementGroup));
        var context = new ScopeResolutionContext();

        var scopes = await ResolveAsync(provider, context, TestContext.Current.CancellationToken);

        Assert.Equal("/subscriptions/" + Subscription, Assert.Single(scopes).Id);
        Assert.Empty(context.UnresolvedTargets);
    }

    [Fact]
    public async Task A_null_context_throws_at_the_call()
    {
        using var harness = new AzureTestHarness();
        var provider = harness.CreateProvider();

        Assert.Throws<ArgumentNullException>(() => provider.ResolveScopesAsync(null!, TestContext.Current.CancellationToken));
        await Task.CompletedTask;
    }

    // 19.8: the caller cancels while a request is in flight; the provider throws a cancellation and nothing was reported for the request that was in flight.

    public static TheoryData<string, string> CancelledStages()
    {
        var data = new TheoryData<string, string>();
        foreach (var stage in new[] { "subscription list", "one subscription", "management group query" })
        {
            foreach (var failure in new[] { "IOException", "500", "unreadable" })
            {
                data.Add(stage, failure);
            }
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(CancelledStages))]
    public async Task A_caller_that_cancels_while_a_request_is_in_flight_gets_a_cancellation_and_nothing_is_reported_for_it(string stage, string failure)
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        Func<RecordedRequest, bool> isStage = stage switch
        {
            "subscription list" => IsSubscriptionList,
            "one subscription" => request => IsSubscriptionGet(request, Subscription),
            _ => IsSubscriptionQuery,
        };
        harness.Handler.Override(
            isStage,
            _ =>
            {
                source.Cancel();
                return failure switch
                {
                    "IOException" => throw new IOException("The connection was torn down. " + Marker),
                    "500" => CertificateFixtures.ServiceError(HttpStatusCode.InternalServerError, "InternalError"),
                    _ => FixtureReplayHandler.JsonResponse(HttpStatusCode.OK, "<html>" + Marker + "</html>"),
                };
            });
        var provider = stage switch
        {
            "subscription list" => harness.CreateProvider(),
            "one subscription" => ProviderFor(harness, AzureScanTarget.Subscription(Subscription)),
            _ => ProviderFor(harness, AzureScanTarget.ManagementGroup(ManagementGroup)),
        };
        var context = new ScopeResolutionContext();

        var exception = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ResolveAsync(provider, context, source.Token));

        Assert.Equal(source.Token, exception.CancellationToken);
        Assert.Null(exception.InnerException);
        Assert.DoesNotContain(Marker, exception.ToString(), StringComparison.Ordinal);
        Assert.Empty(context.UnresolvedTargets);
    }

    [Fact]
    public async Task A_bug_that_a_request_throws_is_thrown_as_it_is_also_when_the_caller_cancelled()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        harness.Handler.Override(
            IsSubscriptionList,
            _ =>
            {
                source.Cancel();
                throw new NotSupportedException("A bug.");
            });
        var provider = harness.CreateProvider();

        await Assert.ThrowsAsync<NotSupportedException>(() => ResolveAsync(provider, new ScopeResolutionContext(), source.Token));
    }

    // A transport that does not look at the token: page 2 must not be asked for after the caller cancelled while page 1 was answered.
    [Fact]
    public async Task A_caller_that_cancelled_while_the_first_page_was_answered_does_not_get_a_second_request()
    {
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        harness.Handler.Override(
            request => IsSubscriptionList(request) && !IsSecondPage(request),
            _ =>
            {
                source.Cancel();
                return SubscriptionListAnswer([SubscriptionEntry(Subscription)], NextPage);
            });
        var provider = harness.CreateProvider();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ResolveAsync(provider, new ScopeResolutionContext(), source.Token));

        Assert.DoesNotContain(harness.Handler.Requests, IsSecondPage);
    }

    // A loop over targets looks at the token before each request. The caller takes the scope of the first target, cancels, and asks for the next one: the request for the
    // second target is never sent, and nothing is reported for it.
    [Fact]
    public async Task A_caller_that_cancelled_between_two_targets_does_not_get_a_request_for_the_second()
    {
        const string Second = "00000000-0000-0000-0000-000000000002";
        using var harness = new AzureTestHarness();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        var provider = ProviderFor(harness, AzureScanTarget.Subscription(Subscription), AzureScanTarget.Subscription(Second));
        var context = new ScopeResolutionContext();
        await using var scopes = provider.ResolveScopesAsync(context, source.Token).GetAsyncEnumerator(source.Token);

        Assert.True(await scopes.MoveNextAsync());
        Assert.Equal("/subscriptions/" + Subscription, scopes.Current.Id);
        await source.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await scopes.MoveNextAsync());

        Assert.DoesNotContain(harness.Handler.Requests, request => IsSubscriptionGet(request, Second));
        Assert.Empty(context.UnresolvedTargets);
    }

    // 19.6: a refusal of the guard that something wrapped reaches the caller as the refusal itself.

    public static TheoryData<string> Wrappers() => new() { "request failed", "two levels", "aggregate in an invalid operation" };

    private static Exception Wrap(string wrapper, ReadOnlyGuardException refusal) => wrapper switch
    {
        "request failed" => new RequestFailedException(0, "The request failed.", null, refusal),
        "two levels" => new InvalidOperationException("outer", new RequestFailedException(0, "The request failed.", null, refusal)),
        _ => new InvalidOperationException("outer", new AggregateException(new IOException("first"), refusal)),
    };

    [Theory]
    [MemberData(nameof(Wrappers))]
    public async Task A_wrapped_refusal_of_the_guard_in_the_subscription_list_is_thrown_as_the_refusal_itself(string wrapper)
    {
        using var harness = new AzureTestHarness();
        var refusal = new ReadOnlyGuardException("refused");
        harness.Handler.Override(IsSubscriptionList, _ => throw Wrap(wrapper, refusal));
        var provider = harness.CreateProvider();
        var context = new ScopeResolutionContext();

        var thrown = await Assert.ThrowsAsync<ReadOnlyGuardException>(() => ResolveAsync(provider, context, TestContext.Current.CancellationToken));

        Assert.Same(refusal, thrown);
        Assert.Empty(context.UnresolvedTargets);
    }

    [Theory]
    [MemberData(nameof(Wrappers))]
    public async Task A_wrapped_refusal_of_the_guard_in_one_subscription_is_thrown_as_the_refusal_itself(string wrapper)
    {
        using var harness = new AzureTestHarness();
        var refusal = new ReadOnlyGuardException("refused");
        harness.Handler.Override(request => IsSubscriptionGet(request, Subscription), _ => throw Wrap(wrapper, refusal));
        var provider = ProviderFor(harness, AzureScanTarget.Subscription(Subscription));

        var thrown = await Assert.ThrowsAsync<ReadOnlyGuardException>(() => ResolveAsync(provider, new ScopeResolutionContext(), TestContext.Current.CancellationToken));

        Assert.Same(refusal, thrown);
    }

    [Theory]
    [MemberData(nameof(Wrappers))]
    public async Task A_wrapped_refusal_of_the_guard_in_the_management_group_query_is_thrown_as_the_refusal_itself(string wrapper)
    {
        using var harness = new AzureTestHarness();
        var refusal = new ReadOnlyGuardException("refused");
        harness.Handler.Override(IsSubscriptionQuery, _ => throw Wrap(wrapper, refusal));
        var provider = ProviderFor(harness, AzureScanTarget.ManagementGroup(ManagementGroup));

        var thrown = await Assert.ThrowsAsync<ReadOnlyGuardException>(() => ResolveAsync(provider, new ScopeResolutionContext(), TestContext.Current.CancellationToken));

        Assert.Same(refusal, thrown);
    }
}

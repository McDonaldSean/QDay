// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Text.Json;

using Azure.Core;
using Azure.Identity;

using QDay.Azure.Internal;
using QDay.Core.Model;

namespace QDay.Azure.Tests;

/// <summary>
/// Section 20.4 and 20.7.3: an <see cref="AggregateException"/> is its last attempt, also for <see cref="AzureErrors.IsUnreadableAnswer(Exception)"/> and so for the
/// credential wrapper and the Resource Graph client. The integrity check comes first and looks at the whole aggregate, in any position.
/// </summary>
public class AggregateAttemptTests
{
    private const string Marker = "SECRET-BODY-MARKER";
    private const string Message = "The credential failed to provide a token. See the inner exception.";

    private static readonly TokenRequestContext VaultRequest = new(["https://vault.azure.net/.default"]);

    private static bool IsGraph(RecordedRequest request) => request.Method == "POST" && request.Url.AbsolutePath == "/providers/Microsoft.ResourceGraph/resources";

    // The last attempt could not be read: replaced by the wrapper, true for IsUnreadableAnswer.
    public static TheoryData<Exception> UnreadableAggregates() => new()
    {
        new AggregateException(new InvalidOperationException("x")),
        new AggregateException(new ArgumentException("x")),
        new AggregateException(new AggregateException(new InvalidOperationException("x"))),
        new AggregateException(new IOException("first"), new InvalidOperationException("last")),
    };

    // The last attempt is not on the list, or a refusal of the guard is in the aggregate in any position, or the aggregate is empty: passed on unchanged, false.
    public static TheoryData<Exception> OtherAggregates()
    {
        var data = new TheoryData<Exception>
        {
            new AggregateException(new InvalidOperationException("first"), new IOException("last")),
            new AggregateException(new AuthenticationFailedException("The credential could not sign in.")),
            new AggregateException(),
            new AggregateException(new InvalidOperationException("first"), new ReadOnlyGuardException("refused")),
            new AggregateException(new ReadOnlyGuardException("refused"), new InvalidOperationException("last")),
        };

        foreach (var aggregate in IntegrityCases().Concat(DisposedCases()))
        {
            data.Add(aggregate);
        }

        return data;
    }

    // A refusal of the guard in a position that neither the first nor the last of a two-element aggregate tests (the survivor O1): the walk through InnerExceptions
    // is what finds it. Not one of these depends on the last attempt: the last is an IOException or an InvalidOperationException, which is what it would be judged by.
    public static TheoryData<Exception> IntegrityAggregates() => DataOf(IntegrityCases());

    private static Exception[] IntegrityCases() =>
    [
        new AggregateException(new IOException("first"), new ReadOnlyGuardException("refused"), new IOException("last")),
        new AggregateException(new IOException("first"), new ReadOnlyGuardException("refused"), new InvalidOperationException("last")),
        new AggregateException(new IOException("first"), new AggregateException(new ReadOnlyGuardException("refused"), new IOException("nested"))),
    ];

    // A disposed object is not an unreadable answer, also when it is the last attempt of an aggregate (the survivor O5).
    public static TheoryData<Exception> DisposedAggregates() => DataOf(DisposedCases());

    private static Exception[] DisposedCases() =>
    [
        new AggregateException(new ObjectDisposedException("x")),
        new AggregateException(new IOException("first"), new ObjectDisposedException("last")),
    ];

    private static TheoryData<Exception> DataOf(Exception[] cases)
    {
        var data = new TheoryData<Exception>();
        foreach (var aggregate in cases)
        {
            data.Add(aggregate);
        }

        return data;
    }

    private static AudienceCheckedCredential WrapperOf(TokenCredential inner) => AzureClientFactory.CreateKeyVaultCredential(inner, ResolvedEnvironment.Public);

    [Theory]
    [MemberData(nameof(UnreadableAggregates))]
    public void An_aggregate_whose_last_attempt_could_not_be_read_is_an_unreadable_answer_and_is_mapped_as_one(Exception aggregate)
    {
        Assert.True(AzureErrors.IsUnreadableAnswer(aggregate));
        Assert.True(AzureErrors.TryMap(aggregate, out var reason, out var code));
        Assert.Equal((SkipReason.Error, "UnreadableResponse"), (reason, code));
    }

    [Theory]
    [MemberData(nameof(OtherAggregates))]
    public void Any_other_aggregate_is_not_an_unreadable_answer(Exception aggregate)
    {
        Assert.False(AzureErrors.IsUnreadableAnswer(aggregate));
    }

    // Both orders matter: the integrity check looks at the whole aggregate before the last attempt is looked at.
    [Fact]
    public void An_aggregate_with_a_refusal_of_the_guard_in_any_position_is_neither_unreadable_nor_mapped()
    {
        var guard = new ReadOnlyGuardException("refused");
        Exception[] cases =
        [
            new AggregateException(new InvalidOperationException("first"), guard),
            new AggregateException(guard, new InvalidOperationException("last")),
        ];

        foreach (var aggregate in cases)
        {
            Assert.False(AzureErrors.IsUnreadableAnswer(aggregate));
            Assert.False(AzureErrors.TryMap(aggregate, out _, out _));
        }
    }

    // Section 21.4, items 3 and 4: neither is mapped, whatever its last attempt is. The integrity check walks every inner exception of the aggregate, and the exclusion of
    // a disposed object holds for the last attempt of an aggregate too. (IsUnreadableAnswer and the wrapper are covered by the two theories of OtherAggregates, which holds these.)
    [Theory]
    [MemberData(nameof(IntegrityAggregates))]
    [MemberData(nameof(DisposedAggregates))]
    public void An_aggregate_with_a_refusal_of_the_guard_in_any_position_or_a_disposed_object_as_its_last_attempt_is_not_mapped(Exception aggregate)
    {
        Assert.False(AzureErrors.TryMap(aggregate, out _, out _));
        Assert.False(AzureErrors.IsUnreadableAnswer(aggregate));
    }

    [Theory]
    [MemberData(nameof(UnreadableAggregates))]
    public async Task The_wrapper_replaces_an_aggregate_whose_last_attempt_could_not_be_read_with_an_authentication_failure_that_has_the_aggregate_inside_by_both_methods(Exception aggregate)
    {
        var throwsAtTheCall = WrapperOf(new ThrowingCredential(aggregate, throwSynchronously: true));
        var returnsAFaultedTask = WrapperOf(new ThrowingCredential(aggregate, throwSynchronously: false));

        var sync = Assert.Throws<AuthenticationFailedException>(() => throwsAtTheCall.GetToken(VaultRequest, TestContext.Current.CancellationToken));
        var asyncAtTheCall = await Assert.ThrowsAsync<AuthenticationFailedException>(async () => await throwsAtTheCall.GetTokenAsync(VaultRequest, TestContext.Current.CancellationToken));
        var asyncFaulted = await Assert.ThrowsAsync<AuthenticationFailedException>(async () => await returnsAFaultedTask.GetTokenAsync(VaultRequest, TestContext.Current.CancellationToken));

        foreach (var exception in new[] { sync, asyncAtTheCall, asyncFaulted })
        {
            Assert.Equal(Message, exception.Message);
            Assert.Same(aggregate, exception.InnerException);
        }
    }

    [Theory]
    [MemberData(nameof(OtherAggregates))]
    public async Task The_wrapper_passes_any_other_aggregate_on_as_the_same_instance_by_both_methods(Exception aggregate)
    {
        var throwsAtTheCall = WrapperOf(new ThrowingCredential(aggregate, throwSynchronously: true));
        var returnsAFaultedTask = WrapperOf(new ThrowingCredential(aggregate, throwSynchronously: false));

        var sync = Record.Exception(() => throwsAtTheCall.GetToken(VaultRequest, TestContext.Current.CancellationToken));
        var asyncAtTheCall = await Record.ExceptionAsync(async () => await throwsAtTheCall.GetTokenAsync(VaultRequest, TestContext.Current.CancellationToken));
        var asyncFaulted = await Record.ExceptionAsync(async () => await returnsAFaultedTask.GetTokenAsync(VaultRequest, TestContext.Current.CancellationToken));

        Assert.Same(aggregate, sync);
        Assert.Same(aggregate, asyncAtTheCall);
        Assert.Same(aggregate, asyncFaulted);
    }

    // End to end: a credential that blocks on a task throws an AggregateException(InvalidOperationException).

    [Fact]
    public async Task A_credential_that_throws_an_aggregate_of_an_invalid_operation_gives_one_skipped_vault_with_an_authentication_failure_and_the_listing_throws_one()
    {
        using var harness = new AzureTestHarness();
        var credential = new ThrowingCredential(new AggregateException(new InvalidOperationException("The task was faulted.")));
        var scanner = harness.CreateScanner(configureOptions: options => options.Credential = credential);

        var scan = await scanner.GetVulnerableCertificatesAsync(CertificateFixtures.MainVaultUri, cancellationToken: TestContext.Current.CancellationToken);
        var listing = await Assert.ThrowsAsync<AuthenticationFailedException>(async () =>
            await scanner.GetKeyVaultsAsync(CertificateFixtures.SubscriptionId, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken));

        Assert.False(scan.IsComplete);
        var skipped = Assert.Single(scan.Skipped);
        Assert.Equal((SkipReason.AuthenticationFailed, "AuthenticationFailedException", "Microsoft.KeyVault/vaults"), (skipped.Reason, skipped.ErrorCode, skipped.ResourceType));
        Assert.IsType<AggregateException>(listing.InnerException);
        Assert.DoesNotContain("could not be read", listing.Message, StringComparison.Ordinal);
        Assert.True(credential.Calls >= 2);
    }

    // Resource Graph: an aggregate whose last attempt could not be read is the fixed InvalidDataException, and nothing of its text is quoted.

    [Fact]
    public async Task A_resource_graph_aggregate_whose_last_attempt_could_not_be_read_is_the_fixed_invalid_data_exception_with_nothing_of_the_text()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsGraph, _ => throw new AggregateException(new IOException("x"), new JsonException(Marker)));
        var scanner = harness.CreateScanner();

        var exception = await Assert.ThrowsAsync<InvalidDataException>(async () =>
            await scanner.GetKeyVaultsAsync(CertificateFixtures.SubscriptionId, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken));

        Assert.Equal("Resource Manager answered with data that could not be read.", exception.Message);
        Assert.Null(exception.InnerException);
        Assert.DoesNotContain(Marker, exception.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_resource_graph_aggregate_whose_last_attempt_is_a_network_failure_is_not_replaced()
    {
        using var harness = new AzureTestHarness();
        harness.Handler.Override(IsGraph, _ => throw new AggregateException(new JsonException(Marker), new IOException("x")));
        var scanner = harness.CreateScanner();

        var exception = await Record.ExceptionAsync(async () =>
            await scanner.GetKeyVaultsAsync(CertificateFixtures.SubscriptionId, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken));

        Assert.NotNull(exception);
        Assert.IsNotType<InvalidDataException>(exception);
    }
}

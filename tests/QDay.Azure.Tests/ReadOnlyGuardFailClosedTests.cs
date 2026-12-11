// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Core;
using Azure.Core.Pipeline;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

/// <summary>
/// Section 18.1: the guard refuses with its own exception, whatever goes wrong. A refusal of the guard stops the scan; any other exception from the guard or
/// from the transport would be taken for an answer that cannot be read, and the scan would go on.
/// </summary>
public class ReadOnlyGuardFailClosedTests
{
    private const string MainHost = "kv-qday-main.vault.azure.net";
    private const string Marker = "SECRET-URI-MARKER";
    private const string Subscriptions = "https://management.azure.com/subscriptions?api-version=2022-12-01";
    private const string VaultList = "https://" + MainHost + "/certificates?api-version=2026-04-01";

    // The characters that make a host that System.Uri parses but that is not a valid international name: IdnHost throws for them.
    // U+2025 is TWO DOT LEADER, U+FF0F is FULLWIDTH SOLIDUS, U+3002 is IDEOGRAPHIC FULL STOP and U+00AD is the soft hyphen.
    private static readonly string[] HostCharacters = ["‥", "／", "。", "­"];

    public static TheoryData<string> Characters()
    {
        var data = new TheoryData<string>();
        foreach (var character in HostCharacters)
        {
            data.Add(character);
        }

        return data;
    }

    public static TheoryData<string, string> KindsAndCharacters()
    {
        var data = new TheoryData<string, string>();
        foreach (var kind in new[] { "resource-manager", "vault", "deny-all" })
        {
            foreach (var character in HostCharacters)
            {
                data.Add(kind, character);
            }
        }

        return data;
    }

    // The guard that belongs to a name, and a request that it allows.
    private static ReadOnlyGuard GuardOf(string kind) => kind switch
    {
        "resource-manager" => ReadOnlyGuard.ForResourceManager(ResolvedEnvironment.Public),
        "vault" => TestGuards.MainVault(ResolvedEnvironment.Public),
        _ => ReadOnlyGuard.DenyAll(ResolvedEnvironment.Public),
    };

    private static void AssertAscii(string message) => Assert.All(message, c => Assert.InRange(c, ' ', '~'));

    // 1. The guard itself.

    [Theory]
    [MemberData(nameof(KindsAndCharacters))]
    public void A_host_that_is_not_a_valid_name_is_refused_with_the_guards_own_exception_and_an_ASCII_message_that_still_names_the_target(string kind, string character)
    {
        // new Uri accepts every one of these hosts, so no case is skipped.
        var uri = new Uri("https://evil" + character + "example/x?api-version=1");

        var exception = Assert.Throws<ReadOnlyGuardException>(() => GuardOf(kind).Check("GET", uri, []));

        AssertAscii(exception.Message);
        Assert.Null(exception.InnerException);

        // The message names the method, the scheme, the host as it was written (the character is shown as a question mark) and the path, and never the query.
        // The shorter text without a target is what Describe falls back to when it cannot build this one: reading IdnHost would have caused that.
        Assert.StartsWith("The read-only guard refused GET https://evil", exception.Message, StringComparison.Ordinal);
        Assert.Contains("example/x: ", exception.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("api-version", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(KindsAndCharacters))]
    public void A_look_alike_of_the_allowed_host_is_refused_with_the_guards_own_exception(string kind, string character)
    {
        var host = kind == "resource-manager" ? "management.azure.com" : MainHost;
        var uri = new Uri("https://" + host + character + "/certificates?api-version=2026-04-01");

        var exception = Assert.Throws<ReadOnlyGuardException>(() => GuardOf(kind).Check("GET", uri, []));

        AssertAscii(exception.Message);
        Assert.StartsWith("The read-only guard refused GET https://", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("resource-manager", Subscriptions)]
    [InlineData("vault", VaultList)]
    public void When_examining_the_request_throws_anything_else_the_request_is_refused_as_one_that_could_not_be_examined(string kind, string url)
    {
        var exception = Assert.Throws<ReadOnlyGuardException>(() => GuardOf(kind).Check("GET", new Uri(url), ThrowingHeaders(new InvalidOperationException(Marker + " " + url))));

        Assert.Equal("The read-only guard refused a GET request: it could not be examined.", exception.Message);
        Assert.Null(exception.InnerException);
        Assert.DoesNotContain(Marker, exception.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void A_refusal_of_the_guard_that_comes_up_while_examining_the_request_is_not_replaced()
    {
        var refusal = new ReadOnlyGuardException("a refusal from below");

        var exception = Assert.Throws<ReadOnlyGuardException>(() => GuardOf("resource-manager").Check("GET", new Uri(Subscriptions), ThrowingHeaders(refusal)));

        Assert.Same(refusal, exception);
    }

    [Fact]
    public void A_null_argument_is_still_an_ArgumentNullException_and_not_a_refusal()
    {
        var guard = GuardOf("resource-manager");

        Assert.Throws<ArgumentNullException>(() => guard.Check("GET", null!, []));
        Assert.Throws<ArgumentNullException>(() => guard.Check("GET", new Uri(Subscriptions), null!));
        Assert.Throws<ArgumentNullException>(() => guard.Check((Request)null!));
    }

    private static IEnumerable<string> ThrowingHeaders(Exception exception)
    {
        yield return "Accept";
        throw exception;
    }

    // 2. The guarded transport.

    // fault, the exception the double throws, and the start of the message that the refusal must have.
    public static TheoryData<RequestFault, Exception, string> Faults() => new()
    {
        { RequestFault.Method, new InvalidOperationException(Marker), "The read-only guard could not examine a request, so the request was refused." },
        // The guard examines the headers inside its own net, so its message comes out, not the one of the transport.
        { RequestFault.Headers, new InvalidOperationException(Marker), "The read-only guard refused a GET request: it could not be examined." },
        { RequestFault.Uri, new NotSupportedException(Marker), "The read-only guard could not examine a request, so the request was refused." },
        { RequestFault.Method, new IOException(Marker), "The read-only guard could not examine a request, so the request was refused." },

        // The guard builds the URI itself and turns this one into its own refusal before the transport's net is needed.
        { RequestFault.Uri, new InvalidOperationException(Marker), "The read-only guard refused a GET request: its URI could not be built." },
    };

    [Theory]
    [MemberData(nameof(Faults))]
    public async Task A_request_whose_examination_throws_is_refused_by_both_methods_and_the_inner_transport_is_not_called(RequestFault fault, Exception thrown, string expectedMessage)
    {
        var inner = new CountingTransport();
        var transport = new GuardedTransport(inner, ReadOnlyGuard.ForResourceManager(ResolvedEnvironment.Public));
        using var message = new HttpMessage(new FaultyRequest(fault, thrown), new ResponseClassifier());

        var sync = Assert.Throws<ReadOnlyGuardException>(() => transport.Process(message));
        var async = await Assert.ThrowsAsync<ReadOnlyGuardException>(async () => await transport.ProcessAsync(message));

        Assert.Equal(0, inner.ProcessCalls);
        foreach (var exception in new[] { sync, async })
        {
            Assert.Equal(expectedMessage, exception.Message);
            Assert.Null(exception.InnerException);
            Assert.DoesNotContain(Marker, exception.ToString(), StringComparison.Ordinal);
        }
    }

    public static TheoryData<Exception> FailuresOfTheInnerTransport() => new()
    {
        new HttpRequestException(HttpRequestError.NameResolutionError, "The name does not resolve."),
        new IOException("The connection was torn down."),
        new InvalidOperationException("The inner transport is in a state that does not allow this."),
        new NotSupportedException("The inner transport cannot do this."),
        new TaskCanceledException("The inner transport timed out."),
    };

    [Theory]
    [MemberData(nameof(FailuresOfTheInnerTransport))]
    public async Task A_failure_of_the_inner_transport_comes_out_unchanged_by_both_methods(Exception failure)
    {
        var inner = new CountingTransport { Failure = failure };
        var transport = new GuardedTransport(inner, ReadOnlyGuard.ForResourceManager(ResolvedEnvironment.Public));
        using var message = new HttpMessage(TestRequests.Create("GET", Subscriptions), new ResponseClassifier());

        var sync = Record.Exception(() => transport.Process(message));
        var async = await Record.ExceptionAsync(async () => await transport.ProcessAsync(message));

        Assert.Same(failure, sync);
        Assert.Same(failure, async);
        Assert.Equal(2, inner.ProcessCalls);
    }

    // 3. Through the real clients and the replay handler.

    // The doubles.

    private sealed class CountingTransport : HttpPipelineTransport
    {
        private int _processCalls;

        public int ProcessCalls => Volatile.Read(ref _processCalls);

        public Exception? Failure { get; init; }

        public override Request CreateRequest() => throw new NotSupportedException("The test transport creates no request.");

        public override void Process(HttpMessage message)
        {
            Interlocked.Increment(ref _processCalls);
            if (Failure is not null)
            {
                throw Failure;
            }
        }

        public override ValueTask ProcessAsync(HttpMessage message)
        {
            Interlocked.Increment(ref _processCalls);
            return Failure is not null ? ValueTask.FromException(Failure) : ValueTask.CompletedTask;
        }
    }
}

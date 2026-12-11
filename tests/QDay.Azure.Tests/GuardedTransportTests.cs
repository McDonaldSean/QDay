// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Text;

using Azure.Core;
using Azure.Core.Pipeline;

using QDay.Azure.Internal;

namespace QDay.Azure.Tests;

public class GuardedTransportTests
{
    private const string Subscriptions = "https://management.azure.com/subscriptions?api-version=2022-12-01";

    private static (HttpPipeline Pipeline, RecordingTransport Inner, AttemptCounter Attempts, RecordingHandler Handler) Build(ReadOnlyGuard guard)
    {
        var handler = new RecordingHandler();
        var inner = new RecordingTransport(new HttpClientTransport(new HttpClient(handler, disposeHandler: false)));
        var options = new PlainOptions { Transport = new GuardedTransport(inner, guard) };

        // The retry policy is left on, with a short delay, so that a retry of a refused request would show.
        options.Retry.MaxRetries = 3;
        options.Retry.Delay = TimeSpan.FromMilliseconds(1);
        options.Retry.Mode = RetryMode.Fixed;

        var attempts = new AttemptCounter();
        options.AddPolicy(attempts, HttpPipelinePosition.PerRetry);
        return (HttpPipelineBuilder.Build(options), inner, attempts, handler);
    }

    private static HttpMessage CreateMessage(HttpPipeline pipeline, string method, string url, bool authenticated)
    {
        var message = pipeline.CreateMessage();
        message.Request.Method = new RequestMethod(method);
        message.Request.Uri.Reset(new Uri(url));
        if (authenticated)
        {
            message.Request.Headers.Add("Authorization", "Bearer fake-token-for-tests");
        }

        return message;
    }

    [Fact]
    public async Task A_refused_request_throws_the_guard_exception_unchanged_and_is_not_retried()
    {
        var (pipeline, inner, attempts, handler) = Build(ReadOnlyGuard.ForCertificateVault(ResolvedEnvironment.Public, "kv-qday-main.vault.azure.net"));
        using var message = CreateMessage(pipeline, "DELETE", "https://kv-qday-main.vault.azure.net/certificates/x?api-version=2026-04-01", authenticated: true);

        var exception = await Assert.ThrowsAsync<ReadOnlyGuardException>(async () => await pipeline.SendAsync(message, TestContext.Current.CancellationToken));

        Assert.StartsWith("The read-only guard refused DELETE https://kv-qday-main.vault.azure.net/certificates/x", exception.Message, StringComparison.Ordinal);
        Assert.Equal(1, attempts.Count);
        Assert.Equal(0, inner.ProcessCalls);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public void A_refused_request_is_refused_by_the_synchronous_path_too()
    {
        var (pipeline, inner, attempts, handler) = Build(ReadOnlyGuard.ForResourceManager(ResolvedEnvironment.Public));
        using var message = CreateMessage(pipeline, "PUT", "https://management.azure.com/subscriptions/11111111-1111-1111-1111-111111111111?api-version=2022-12-01", authenticated: true);

        Assert.Throws<ReadOnlyGuardException>(() => pipeline.Send(message, TestContext.Current.CancellationToken));

        Assert.Equal(1, attempts.Count);
        Assert.Equal(0, inner.ProcessCalls);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task A_read_with_a_body_is_refused_on_both_paths_and_never_reaches_the_inner_transport()
    {
        var (pipeline, inner, attempts, handler) = Build(ReadOnlyGuard.ForResourceManager(ResolvedEnvironment.Public));
        using var first = CreateMessage(pipeline, "GET", Subscriptions, authenticated: true);
        first.Request.Content = RequestContent.Create("{}"u8.ToArray());
        using var second = CreateMessage(pipeline, "GET", Subscriptions, authenticated: true);
        second.Request.Content = RequestContent.Create("{}"u8.ToArray());

        var refusal = await Assert.ThrowsAsync<ReadOnlyGuardException>(async () => await pipeline.SendAsync(first, TestContext.Current.CancellationToken));
        Assert.Throws<ReadOnlyGuardException>(() => pipeline.Send(second, TestContext.Current.CancellationToken));

        Assert.Contains("must not carry a body", refusal.Message, StringComparison.Ordinal);
        Assert.Equal(2, attempts.Count);
        Assert.Equal(0, inner.ProcessCalls);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task An_allowed_request_passes_through_the_synchronous_path_too()
    {
        var (pipeline, inner, _, handler) = Build(ReadOnlyGuard.ForResourceManager(ResolvedEnvironment.Public));
        using var message = CreateMessage(pipeline, "GET", Subscriptions, authenticated: true);

        pipeline.Send(message, TestContext.Current.CancellationToken);

        Assert.Equal(200, message.Response.Status);
        Assert.Equal(1, inner.ProcessCalls);
        Assert.Single(handler.Requests);
    }

    [Fact]
    public void CreateRequest_and_Update_delegate_to_the_inner_transport()
    {
        using var handler = new RecordingHandler();
        var inner = new RecordingTransport(new HttpClientTransport(new HttpClient(handler, disposeHandler: false)));
        var guarded = new GuardedTransport(inner, ReadOnlyGuard.ForResourceManager(ResolvedEnvironment.Public));

        var request = guarded.CreateRequest();
        guarded.Update(new HttpPipelineTransportOptions());

        Assert.NotNull(request);
        Assert.Equal(1, inner.CreateRequestCalls);
        Assert.Equal(1, inner.UpdateCalls);
        Assert.Equal(0, inner.ProcessCalls);
    }

    [Fact]
    public void Update_refuses_to_enable_redirects_and_does_not_update_the_inner_transport()
    {
        using var handler = new RecordingHandler();
        var inner = new RecordingTransport(new HttpClientTransport(new HttpClient(handler, disposeHandler: false)));
        var guarded = new GuardedTransport(inner, ReadOnlyGuard.ForResourceManager(ResolvedEnvironment.Public));

        var exception = Assert.Throws<ReadOnlyGuardException>(() => guarded.Update(new HttpPipelineTransportOptions { IsClientRedirectEnabled = true }));

        Assert.Contains("redirect", exception.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("not checked by the guard", exception.Message, StringComparison.Ordinal);
        Assert.Equal(0, inner.UpdateCalls);
    }

    [Fact]
    public void Update_with_redirects_disabled_hands_the_same_options_to_the_inner_transport()
    {
        using var handler = new RecordingHandler();
        var inner = new RecordingTransport(new HttpClientTransport(new HttpClient(handler, disposeHandler: false)));
        var guarded = new GuardedTransport(inner, ReadOnlyGuard.ForResourceManager(ResolvedEnvironment.Public));
        var options = new HttpPipelineTransportOptions { IsClientRedirectEnabled = false };

        guarded.Update(options);

        Assert.Equal(1, inner.UpdateCalls);
        Assert.Same(options, inner.LastOptions);
    }

    [Fact]
    public void Update_rejects_null()
    {
        using var handler = new RecordingHandler();
        var inner = new RecordingTransport(new HttpClientTransport(new HttpClient(handler, disposeHandler: false)));
        var guarded = new GuardedTransport(inner, ReadOnlyGuard.ForResourceManager(ResolvedEnvironment.Public));

        Assert.Throws<ArgumentNullException>(() => guarded.Update(null!));
        Assert.Equal(0, inner.UpdateCalls);
    }

    [Fact]
    public void The_constructor_rejects_null()
    {
        using var handler = new RecordingHandler();
        var inner = new RecordingTransport(new HttpClientTransport(new HttpClient(handler, disposeHandler: false)));

        Assert.Throws<ArgumentNullException>(() => new GuardedTransport(null!, ReadOnlyGuard.ForResourceManager(ResolvedEnvironment.Public)));
        Assert.Throws<ArgumentNullException>(() => new GuardedTransport(inner, null!));
    }

    private sealed class RecordingHandler : HttpMessageHandler
    {
        public List<Uri> Requests { get; } = [];

        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request.RequestUri!);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}", Encoding.UTF8, "application/json") };
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(Send(request, cancellationToken));
    }

    private sealed class PlainOptions : ClientOptions
    {
    }

    private sealed class AttemptCounter : HttpPipelineSynchronousPolicy
    {
        private int _count;

        public int Count => Volatile.Read(ref _count);

        public override void OnSendingRequest(HttpMessage message) => Interlocked.Increment(ref _count);
    }

    private sealed class RecordingTransport : HttpPipelineTransport
    {
        private readonly HttpPipelineTransport _real;
        private int _createRequestCalls;
        private int _updateCalls;
        private int _processCalls;

        public RecordingTransport(HttpPipelineTransport real)
        {
            _real = real;
        }

        public int CreateRequestCalls => Volatile.Read(ref _createRequestCalls);

        public int UpdateCalls => Volatile.Read(ref _updateCalls);

        public HttpPipelineTransportOptions? LastOptions { get; private set; }

        public int ProcessCalls => Volatile.Read(ref _processCalls);

        public override Request CreateRequest()
        {
            Interlocked.Increment(ref _createRequestCalls);
            return _real.CreateRequest();
        }

        public override void Process(HttpMessage message)
        {
            Interlocked.Increment(ref _processCalls);
            _real.Process(message);
        }

        public override ValueTask ProcessAsync(HttpMessage message)
        {
            Interlocked.Increment(ref _processCalls);
            return _real.ProcessAsync(message);
        }

        public override void Update(HttpPipelineTransportOptions options)
        {
            Interlocked.Increment(ref _updateCalls);
            LastOptions = options;
            _real.Update(options);
        }
    }
}

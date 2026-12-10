// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;

using Azure.Core;
using Azure.Core.Pipeline;
using Azure.ResourceManager;
using Azure.Security.KeyVault.Certificates;

namespace QDay.Azure.Tests;

/// <summary>
/// Proves a sentence of the documentation: the transport that the SDK uses when the host supplies none does not follow redirects, so a redirect
/// can not be followed below the read-only guard. This is the one test that opens a socket, and only on the loopback address.
/// </summary>
public class DefaultTransportRedirectTests
{
    private const int TimeoutMilliseconds = 30_000;

    [Fact(Timeout = TimeoutMilliseconds)]
    public async Task The_default_transport_of_the_resource_manager_options_does_not_follow_a_redirect()
    {
        await AssertNotFollowedAsync(new ArmClientOptions().Transport, TestContext.Current.CancellationToken);
    }

    [Fact(Timeout = TimeoutMilliseconds)]
    public async Task The_default_transport_of_the_certificate_options_does_not_follow_a_redirect()
    {
        await AssertNotFollowedAsync(new CertificateClientOptions().Transport, TestContext.Current.CancellationToken);
    }

    private static async Task AssertNotFollowedAsync(HttpPipelineTransport transport, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(20));
        await using var server = new LoopbackRedirectServer(timeout.Token);

        var request = transport.CreateRequest();
        request.Method = RequestMethod.Get;
        request.Uri.Reset(new Uri($"http://127.0.0.1:{server.Port}/start"));
        using var message = new HttpMessage(request, new ResponseClassifier());

        await transport.ProcessAsync(message);

        // The redirect itself is the answer.
        Assert.Equal(302, message.Response.Status);
        Assert.True(message.Response.Headers.TryGetValue("Location", out var location));
        Assert.Equal($"http://127.0.0.1:{server.Port}/followed", location);
        Assert.Equal(["/start"], server.Paths);
        Assert.DoesNotContain("/followed", server.Paths);
    }

    // Answers GET /start with 302 and a Location that points back at itself, and every other path with 200, and counts the paths it was asked for.
    private sealed class LoopbackRedirectServer : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly ConcurrentQueue<string> _paths = new();
        private readonly CancellationTokenSource _stop;
        private readonly Task _loop;

        public LoopbackRedirectServer(CancellationToken cancellationToken)
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            _loop = Task.Run(() => AcceptLoopAsync(_stop.Token), CancellationToken.None);
        }

        public int Port { get; }

        public IReadOnlyList<string> Paths => [.. _paths];

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            _listener.Stop();
            try
            {
                await _loop;
            }
            catch (OperationCanceledException)
            {
                // Expected: the loop was stopped.
            }

            _stop.Dispose();
        }

        private async Task AcceptLoopAsync(CancellationToken cancellationToken)
        {
            try
            {
                while (!cancellationToken.IsCancellationRequested)
                {
                    var client = await _listener.AcceptTcpClientAsync(cancellationToken);
                    _ = Task.Run(() => ServeAsync(client, cancellationToken), CancellationToken.None);
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException)
            {
                // The listener was stopped.
            }
        }

        private async Task ServeAsync(TcpClient client, CancellationToken cancellationToken)
        {
            using (client)
            {
                try
                {
                    var stream = client.GetStream();
                    var buffer = new byte[8192];
                    var received = new StringBuilder();
                    while (!received.ToString().Contains("\r\n\r\n", StringComparison.Ordinal))
                    {
                        var read = await stream.ReadAsync(buffer, cancellationToken);
                        if (read == 0)
                        {
                            return;
                        }

                        received.Append(Encoding.ASCII.GetString(buffer, 0, read));
                    }

                    // "GET /start HTTP/1.1"
                    var requestLine = received.ToString().Split("\r\n", 2)[0].Split(' ');
                    var path = requestLine.Length > 1 ? requestLine[1] : string.Empty;
                    _paths.Enqueue(path);

                    var response = string.Equals(path, "/start", StringComparison.Ordinal)
                        ? $"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{Port}/followed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        : "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    await stream.WriteAsync(Encoding.ASCII.GetBytes(response), cancellationToken);
                    await stream.FlushAsync(cancellationToken);
                }
                catch (Exception ex) when (ex is OperationCanceledException or IOException or ObjectDisposedException or SocketException)
                {
                    // The client went away or the test is over.
                }
            }
        }
    }
}

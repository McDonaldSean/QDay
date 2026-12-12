// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Collections.Concurrent;

using Azure.Security.KeyVault.Certificates;

using QDay.Core.Model;

namespace QDay.Azure.Internal;

/// <summary>What reading one certificate from a vault gave: the public part (<see cref="Cer"/>), or the reason and the code why there is none.</summary>
internal sealed record VaultCertificateRead
{
    /// <summary>Gets the DER bytes of the public certificate, or <see langword="null"/> when it could not be read.</summary>
    public byte[]? Cer { get; init; }

    /// <summary>Gets why the certificate could not be read. It is not looked at when <see cref="Cer"/> is set.</summary>
    public SkipReason Reason { get; init; }

    /// <summary>Gets the short error code. It is empty when <see cref="Cer"/> is set.</summary>
    public string Code { get; init; } = string.Empty;
}

/// <summary>
/// Reads the certificates that Application Gateway listener certificates name in a vault (<c>keyVaultSecretId</c>), through the guarded certificate client of that vault: the same
/// <c>GET /certificates/{name}</c>, or <c>GET /certificates/{name}/{version}</c> when the reference has a version, that <see cref="KeyVaultCertificateReader"/> sends. Only the public
/// <see cref="KeyVaultCertificate.Cer"/> is used; the secret is never requested. The vault of a reference may be outside the subscriptions that are scanned.
/// <para>
/// One scan run has one of these (it is held by <see cref="AzureRunCache"/>), and a certificate (host, name, version or current) is read at most once per run: the answer, a certificate or a
/// failure that <see cref="AzureErrors"/> knows, is kept, so that two gateways that use the same certificate cause one request. An exception that is not an answer (a cancellation, a
/// refusal of the read-only guard, a bug) is not kept. The reads are made one at a time, so that no more vaults are read at once than <see cref="AzureScanOptions.MaxConcurrentVaults"/> allows.
/// A failure is mapped as <see cref="KeyVaultCertificateReader"/> maps one: a caller that cancelled gets the cancellation, a refusal of the guard is thrown as it is, and a not found answer (the
/// reference is a secret and not a certificate) is <see cref="SkipReason.NotFound"/> with the code <c>KeyVaultCertificateNotFound</c>. A failure that says the next request to that vault would fail
/// the same way (<see cref="SkipReason.Throttled"/>, <see cref="SkipReason.Unreachable"/>, <see cref="SkipReason.AuthenticationFailed"/>, <see cref="SkipReason.NetworkDenied"/>) is also the answer
/// for every later certificate of that vault in the run, without a request, as <see cref="KeyVaultCertificateReader"/> stops reading such a vault.
/// </para>
/// </summary>
internal sealed class GatewayVaultCertificates
{
    private readonly Func<Uri, CertificateClient> _createClient;
    private readonly ConcurrentDictionary<KeyVaultCertificateReference, VaultCertificateRead> _results = new();

    // A vault whose read failed in a way that says the next request would fail the same way: later references to that vault get the same answer without a request, as the Key Vault reader stops reading such a vault.
    private readonly ConcurrentDictionary<string, VaultCertificateRead> _stoppedVaults = new(StringComparer.OrdinalIgnoreCase);
    private readonly Lock _chain = new();

    // The end of the line of reads that wait for their turn. It only ever completes (it never fails), so waiting for it throws nothing but a cancellation.
    private Task _tail = Task.CompletedTask;

    /// <summary>Initializes a new instance of the <see cref="GatewayVaultCertificates"/> class.</summary>
    /// <param name="clients">The guarded clients.</param>
    public GatewayVaultCertificates(AzureClientFactory clients)
        : this((clients ?? throw new ArgumentNullException(nameof(clients))).CreateCertificateClient)
    {
    }

    // For tests: the caller makes the client. Production code uses the other constructor, so that every client comes from the factory and goes through its read-only guard.
    internal GatewayVaultCertificates(Func<Uri, CertificateClient> createClient)
    {
        ArgumentNullException.ThrowIfNull(createClient);
        _createClient = createClient;
    }

    /// <summary>Reads one certificate, or returns what was read of it before in this run.</summary>
    /// <param name="reference">The certificate.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    /// <returns>The certificate or the reason it could not be read.</returns>
    /// <exception cref="OperationCanceledException">The caller cancelled.</exception>
    /// <exception cref="ReadOnlyGuardException">The request was refused by the read-only guard, however it was wrapped.</exception>
    public async Task<VaultCertificateRead> GetAsync(KeyVaultCertificateReference reference, CancellationToken cancellationToken)
    {
        if (_results.TryGetValue(reference, out var known))
        {
            return known;
        }

        // A transport that does not look at the token must not be asked once the caller has cancelled.
        cancellationToken.ThrowIfCancellationRequested();

        // One read at a time: each waits for the one before it, and a caller that cancels while it waits leaves its place to the next only when the one before it has finished.
        Task previous;
        var mine = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        lock (_chain)
        {
            previous = _tail;
            _tail = mine.Task;
        }

        try
        {
            await previous.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            _ = previous.ContinueWith(_ => mine.TrySetResult(), CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            throw;
        }

        try
        {
            if (_results.TryGetValue(reference, out known))
            {
                return known;
            }

            if (_stoppedVaults.TryGetValue(reference.Host, out var stopped))
            {
                _results[reference] = stopped;
                return stopped;
            }

            var read = await ReadAsync(reference, cancellationToken).ConfigureAwait(false);
            _results[reference] = read;
            if (StopsTheVault(read.Reason) && read.Cer is null)
            {
                _stoppedVaults.TryAdd(reference.Host, read);
            }

            return read;
        }
        finally
        {
            mine.TrySetResult();
        }
    }

    // The same reasons that make the Key Vault reader stop reading a vault.
    private static bool StopsTheVault(SkipReason reason) =>
        reason is SkipReason.Throttled or SkipReason.Unreachable or SkipReason.AuthenticationFailed or SkipReason.NetworkDenied;

    private async Task<VaultCertificateRead> ReadAsync(KeyVaultCertificateReference reference, CancellationToken cancellationToken)
    {
        // The host has passed the vault-host check of the environment, and the client is made from the factory, which checks it again.
        var client = _createClient(new Uri("https://" + reference.Host + "/"));

        // The call holds the SDK call and nothing else, so that a bug here is not taken for a bad answer (see MappedCall).
        var call = await MappedCall.RunAsync(
            async () =>
            {
                if (reference.Version is null)
                {
                    return (await client.GetCertificateAsync(reference.Name, cancellationToken).ConfigureAwait(false)).Value.Cer;
                }

                return (await client.GetCertificateVersionAsync(reference.Name, reference.Version, cancellationToken).ConfigureAwait(false)).Value.Cer;
            },
            ownCall: false,
            cancellationToken).ConfigureAwait(false);

        if (call.Failure is { } failure)
        {
            return new VaultCertificateRead
            {
                Reason = failure.Reason,
                Code = failure.Reason == SkipReason.NotFound ? "KeyVaultCertificateNotFound" : failure.Code,
            };
        }

        return call.Value is { Length: > 0 } cer
            ? new VaultCertificateRead { Cer = cer }
            : new VaultCertificateRead { Reason = SkipReason.Unsupported, Code = "NoCertificateContent" };
    }
}

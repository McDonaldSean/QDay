// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using Azure;
using Azure.Security.KeyVault.Certificates;

namespace QDay.Azure.Tests;

/// <summary>
/// A certificate client that answers the two reads of a single certificate from values written in the test, and records them. It never touches the network.
/// The key of an answer is the name, or <c>name/version</c> when a version is asked for.
/// </summary>
internal sealed class FakeVaultCertificateClient : CertificateClient
{
    private readonly Dictionary<string, byte[]> _certificates;
    private readonly Dictionary<string, Exception> _failures;

    public FakeVaultCertificateClient(Dictionary<string, byte[]>? certificates = null, Dictionary<string, Exception>? failures = null)
    {
        _certificates = certificates ?? [];
        _failures = failures ?? [];
    }

    /// <summary>Gets what was asked for, in order: the name, or <c>name/version</c>.</summary>
    public List<string> Requested { get; } = [];

    public override Task<Response<KeyVaultCertificateWithPolicy>> GetCertificateAsync(string certificateName, CancellationToken cancellationToken = default)
    {
        Answer(certificateName);
        return Task.FromResult(Response.FromValue(KeyVaultTestData.Certificate(certificateName, _certificates[certificateName]), null!));
    }

    public override Task<Response<KeyVaultCertificate>> GetCertificateVersionAsync(string certificateName, string version, CancellationToken cancellationToken = default)
    {
        var key = certificateName + "/" + version;
        Answer(key);
        return Task.FromResult(Response.FromValue((KeyVaultCertificate)KeyVaultTestData.Certificate(certificateName, _certificates[key]), null!));
    }

    private void Answer(string key)
    {
        Requested.Add(key);
        if (_failures.TryGetValue(key, out var failure))
        {
            throw failure;
        }
    }
}

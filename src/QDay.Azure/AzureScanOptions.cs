// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Core;

namespace QDay.Azure;

/// <summary>
/// The settings of an Azure scan. The object is mutable and belongs to the caller: QDay copies and validates it when the
/// scanner or provider is created, so later changes to this object have no effect on a scanner that already exists.
/// Every member has a default, so <c>new AzureScanOptions()</c> scans every subscription the default credential can see in the public cloud.
/// </summary>
public sealed class AzureScanOptions
{
    /// <summary>Gets or sets the name the provider reports in results, logs and metrics. It must not be empty. The default is <c>azure</c>. Two Azure providers in one scan need different names.</summary>
    public string ProviderName { get; set; } = "azure";

    /// <summary>Gets or sets the national cloud to scan. The default is <see cref="AzureCloud.Public"/>.</summary>
    public AzureCloud Cloud { get; set; } = AzureCloud.Public;

    /// <summary>
    /// Gets or sets the credential used for both the Resource Manager and the Key Vault client. When it is <see langword="null"/>, QDay creates a
    /// <c>DefaultAzureCredential</c> whose authority host is the one of <see cref="Cloud"/> and whose tenant is <see cref="TenantId"/> when that is set.
    /// QDay never looks a credential up anywhere else, for example in a dependency-injection container.
    /// </summary>
    public TokenCredential? Credential { get; set; }

    /// <summary>
    /// Gets or sets the tenant the default credential signs in to. It is used only when <see cref="Credential"/> is <see langword="null"/>
    /// and is ignored when a credential is given.
    /// </summary>
    public string? TenantId { get; set; }

    /// <summary>
    /// Gets or sets the HTTP client that carries every request. QDay never disposes it.
    /// <para>
    /// The client's handler must not follow redirects (set <c>AllowAutoRedirect</c> to <see langword="false"/>). The read-only guard checks
    /// each request before it is handed to the client, and a redirect that the handler follows afterwards is not checked. For the same reason
    /// the client should not add default request headers and its handler should not rewrite requests: only the request QDay hands over is checked.
    /// </para>
    /// </summary>
    public HttpClient? HttpClient { get; set; }

    /// <summary>
    /// Gets or sets a callback that QDay calls once for each <see cref="AzureClientKind"/> while the scanner or provider is created. It receives
    /// the <c>ArmClientOptions</c> or <c>CertificateClientOptions</c> that are about to be used, so that a host can add policies, change retries
    /// or diagnostics, or set a transport. Whatever transport is set after the callback is wrapped by the read-only guard, so a transport set here
    /// cannot receive a request that the guard refuses. Logging the <c>Authorization</c> header and turning off the Key Vault challenge resource
    /// verification are not allowed: the scanner or provider then throws <see cref="InvalidOperationException"/> when it is created.
    /// </summary>
    public Action<AzureClientKind, ClientOptions>? ConfigureClientOptions { get; set; }

    /// <summary>
    /// Gets what to scan. An empty list means <see cref="AzureScanTarget.AllSubscriptions"/>. A target that appears twice is scanned once.
    /// Only <c>AzureScanProvider</c> uses this list; <c>AzureKeyVaultScanner</c> ignores it, but the entries are still validated.
    /// </summary>
    public IList<AzureScanTarget> Targets { get; } = [];

    /// <summary>
    /// Gets or sets how many Key Vaults are read at the same time. It must be at least 1. The default is 4.
    /// Only <c>AzureScanProvider</c> uses it; <c>AzureKeyVaultScanner</c> ignores it, but the value is still validated.
    /// </summary>
    public int MaxConcurrentVaults { get; set; } = 4;

    // Tests set 2 to make Resource Graph answer in several pages. null: do not send a page size.
    internal int? ResourceGraphPageSize { get; set; }
}

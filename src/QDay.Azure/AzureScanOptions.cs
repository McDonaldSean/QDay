// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using Azure.Core;
using Azure.ResourceManager;

namespace QDay.Azure;

/// <summary>
/// The settings of an Azure scan. The object is mutable and belongs to the caller: QDay copies and validates it when the
/// scanner or provider is created, so later changes to this object have no effect on a scanner that already exists.
/// Every member has a default, so <c>new AzureScanOptions()</c> scans every subscription the default credential can see in the public cloud.
/// <para>
/// The environment a scan talks to is the Azure SDK's own <see cref="ArmEnvironment"/>, set with <see cref="ArmEnvironment"/>; QDay defines no type of its own for it.
/// The three built-in values, <c>ArmEnvironment.AzurePublicCloud</c>, <c>ArmEnvironment.AzureGovernment</c> and <c>ArmEnvironment.AzureChina</c>, need nothing else. An environment of your
/// own (a sovereign cloud, Azure Stack) is made with <c>new ArmEnvironment(endpoint, audience)</c> and needs two more settings, because the SDK has no type for them:
/// <see cref="KeyVaultDnsSuffix"/>, the DNS suffix under which its vaults live, and a <see cref="Credential"/> that is set up for it, because the sign-in authority belongs to the credential.
/// For example, for made-up names:
/// </para>
/// <code>
/// var options = new AzureScanOptions
/// {
///     ArmEnvironment = new ArmEnvironment(new Uri("https://management.contoso.example"), "https://management.contoso.example"),
///     KeyVaultDnsSuffix = "vault.contoso.example",
///     Credential = credentialThatSignsInToTheEnvironment,
/// };
/// </code>
/// </summary>
public sealed class AzureScanOptions
{
    /// <summary>Gets or sets the name the provider reports in results, logs and metrics. It must not be empty. The default is <c>azure</c>. Two Azure providers in one scan need different names.</summary>
    public string ProviderName { get; set; } = "azure";

    /// <summary>
    /// Gets or sets the environment to scan, the Azure SDK's own value: <c>ArmEnvironment.AzurePublicCloud</c> (the default), <c>ArmEnvironment.AzureGovernment</c>,
    /// <c>ArmEnvironment.AzureChina</c>, or <c>new ArmEnvironment(endpoint, audience)</c> for any other environment, for example
    /// <c>new ArmEnvironment(new Uri("https://management.contoso.example"), "https://management.contoso.example")</c>.
    /// QDay hands the value to its Resource Manager client unchanged, allows the read-only guard to reach only the host of its <c>Endpoint</c>, and lets the Resource Manager client ask
    /// the credential only for its <c>DefaultScope</c>. A <c>ConfigureClientOptions</c> callback that sets <c>ArmClientOptions.Environment</c> to another value makes the scanner or provider throw
    /// <see cref="InvalidOperationException"/> when it is created. A value is another value unless its endpoint has the same <c>AbsoluteUri</c> (the casing of the host does not matter; user information, a query and a fragment do)
    /// and its audience is the same text. That is stricter than the SDK's own <c>==</c>, which compares the endpoint as a <c>Uri</c> and so ignores user information and a fragment.
    /// <para>
    /// The <c>Endpoint</c> must be an absolute <c>https</c> URI on the default port, with no user information, no path beyond <c>/</c>, no query, no fragment, an ASCII host, and a host that is a DNS name of
    /// two or more labels (each 1 to 63 characters of <c>a</c>-<c>z</c>, <c>0</c>-<c>9</c> and <c>-</c> that neither start nor end with <c>-</c>, in lower case after the framework has normalized the host) without a trailing dot,
    /// which refuses an IPv6 literal and a host of one label. The <c>Audience</c> must be 1 or more characters, each a printable ASCII character from <c>!</c> to <c>~</c>, so it holds no white space and no control character.
    /// <c>default(ArmEnvironment)</c> is refused. The scanner or provider throws <see cref="ArgumentException"/> when it is created otherwise.
    /// </para>
    /// <para>
    /// The three built-in values are known by the SDK's own equality, together with the vault suffix and the sign-in authority of each (see <see cref="KeyVaultDnsSuffix"/> and <see cref="Credential"/>).
    /// <c>ArmEnvironment.AzureGermany</c> and every other value is an environment that QDay does not know.
    /// </para>
    /// </summary>
    public ArmEnvironment ArmEnvironment { get; set; } = ArmEnvironment.AzurePublicCloud;

    /// <summary>
    /// Gets or sets the DNS suffix under which the vaults of the environment live, for example <c>vault.azure.net</c>: a vault host is exactly <c>{vault name}.{suffix}</c>, and the read-only guard
    /// lets the client of a vault reach no other host. It is the one value for which the Azure SDK has no type.
    /// When it is <see langword="null"/>, QDay uses the suffix of the built-in environment: <c>vault.azure.net</c> for <c>AzurePublicCloud</c>, <c>vault.usgovcloudapi.net</c> for
    /// <c>AzureGovernment</c> and <c>vault.azure.cn</c> for <c>AzureChina</c>. For any other environment it must be set. When it is set it is used, also with a built-in environment.
    /// <para>
    /// One optional leading dot is dropped and the rest is compared in lower case. It must be two or more DNS labels separated by single dots, each 1 to 63 characters of <c>a</c>-<c>z</c>,
    /// <c>0</c>-<c>9</c> and <c>-</c> that neither start nor end with <c>-</c>, in at most 200 characters; an empty text, white space, a scheme, a slash, a port, a wildcard or a character outside ASCII is refused.
    /// It must not be the Resource Manager host of <see cref="ArmEnvironment"/> or lie under that host, and that host must not itself be a vault host of the suffix. The scanner or provider throws
    /// <see cref="ArgumentException"/> when it is created otherwise. A Key Vault target of another suffix is refused with an <see cref="ArgumentException"/> when the scanner or provider is created.
    /// A vault whose URI in a Resource Graph row is not under this suffix gets no vault URI, is never contacted and is reported as skipped (<see cref="QDay.Core.Model.SkipReason.Unsupported"/>).
    /// </para>
    /// </summary>
    public string? KeyVaultDnsSuffix { get; set; }

    /// <summary>
    /// Gets or sets the credential used for both the Resource Manager and the Key Vault client. When it is <see langword="null"/>, QDay creates a
    /// <c>DefaultAzureCredential</c> whose authority host is the one of the built-in <see cref="ArmEnvironment"/> (<c>AzureAuthorityHosts.AzurePublicCloud</c>, <c>AzureGovernment</c> or <c>AzureChina</c>)
    /// and whose tenant is <see cref="TenantId"/> when that is set. For an environment that QDay does not know there is no option for the sign-in authority, as in the Azure SDK itself, where the authority
    /// belongs to the credential: a <see langword="null"/> credential is then refused with an <see cref="ArgumentException"/> when the scanner or provider is created. Pass a credential that is set up for the environment.
    /// QDay never looks a credential up anywhere else, for example in a dependency-injection container.
    /// <para>
    /// A client can ask the credential only for the scope of its own service: the Resource Manager client for the <c>DefaultScope</c> of the <see cref="ArmEnvironment"/> and the Key Vault client for
    /// the Key Vault scopes of the configured environment (<c>https://{suffix}/.default</c> and <c>https://{suffix}//.default</c>). Each client gets the credential through a wrapper that refuses any other request. A vault's authentication
    /// challenge decides which scope the Key Vault client asks for. A challenge for anything but the scope of the service is refused before the credential is asked:
    /// by the Key Vault client itself when the challenge names a resource that the vault's host does not belong to (that vault is skipped and the scan goes on),
    /// otherwise by QDay with a <see cref="ReadOnlyGuardException"/> (the scan stops). The tenant and the claims of a token request come from the service's challenge and
    /// are handed to the credential unchanged, so the credential may be asked for a token of another tenant than the one it signed in to, still only for the scope of the service.
    /// </para>
    /// <para>
    /// What the credential throws is its own failure and not an answer of the service: an exception of the credential that looks like an unreadable answer
    /// (an <see cref="InvalidOperationException"/>, an <see cref="ArgumentException"/>, a <see cref="FormatException"/> and the like, also inside an
    /// <see cref="AggregateException"/> that ends in one) reaches the caller as an <c>AuthenticationFailedException</c> with the original as its inner exception.
    /// An <c>AuthenticationFailedException</c> of the credential shows up in two ways. <c>GetKeyVaultsAsync</c> throws it. <c>GetCertificatesAsync</c> and <c>GetKeysAsync</c> report
    /// a skipped vault (<c>AuthenticationFailed</c>).
    /// </para>
    /// <para>
    /// QDay keeps the tokens it receives from the credential in memory for as long as the scanner or provider lives, and reuses them for all its clients of one service:
    /// the credential is asked for a Key Vault token once, not once per vault, until that token has less than ten minutes left, and likewise for Resource Manager.
    /// A request that carries claims always goes to the credential, and the token it returns replaces the kept one. The tokens are not written anywhere.
    /// </para>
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
    /// The read-only guard checks each request that QDay's pipeline hands to the transport. An <see cref="System.Net.Http.HttpClient"/> that the host
    /// supplies sits below the guard and must send the request as it is: automatic redirects must be off in its handler
    /// (<c>AllowAutoRedirect</c> set to <see langword="false"/>), because a redirect that the handler follows is not checked. For the same reason
    /// the client should not add default request headers and its handler should not rewrite requests: only the request QDay hands over is checked.
    /// The transport that is used when no <see cref="HttpClient"/> and no transport is supplied does not follow redirects.
    /// </para>
    /// </summary>
    public HttpClient? HttpClient { get; set; }

    /// <summary>
    /// Gets or sets a callback that QDay calls once for each <see cref="AzureClientKind"/> while the scanner or provider is created. It receives
    /// the <c>ArmClientOptions</c>, <c>CertificateClientOptions</c> or <c>KeyClientOptions</c> that are about to be used, so that a host can add policies, change retries
    /// or diagnostics, or set a transport. Whatever transport is in place after the callback returns is wrapped by the read-only guard, so a transport set
    /// here receives only requests that the guard allowed. Logging the <c>Authorization</c> header (or <c>x-ms-authorization-auxiliary</c>, or every header
    /// with <c>*</c>), a logged header name that is not a plain header name (ASCII letters, digits and <c>! # $ % &amp; ' * + - . ^ _ ` | ~</c>; the SDK
    /// compares such names in a way that ignores some characters), turning off the Key Vault challenge resource verification and setting <c>ArmClientOptions.Environment</c> to another value than
    /// <see cref="ArmEnvironment"/> (set that property instead, which also decides the host of the read-only guard and the token scope; leaving it alone or setting the same value is fine) are not allowed: the
    /// scanner or provider then throws <see cref="InvalidOperationException"/> when it is created.
    /// <para>
    /// The read-only guard checks each request that QDay's pipeline hands to the transport. A transport that the host sets here sits below the guard
    /// and must send the request as it is: it must not follow redirects by itself, because a redirect that the transport follows is not checked
    /// (the guard refuses a transport that is told to enable redirects). The transport that is used when the host supplies none does not follow redirects.
    /// The callback, and every transport, <c>HttpClient</c> and policy that comes from the host, run with the trust of the host, which holds the credential
    /// anyway: the guard protects against QDay's own mistakes, unexpected behaviour of the SDK clients and a hostile or broken service, not against the host's code.
    /// A policy must not keep a request and change it after it was handed on.
    /// </para>
    /// <para>
    /// The options object must not be kept or changed after the callback returns. QDay ignores a transport that is set on it later, and each time it
    /// builds a Key Vault client (an <see cref="InvalidOperationException"/> is thrown while a vault is read) it checks the forbidden settings again, such as a
    /// logged header that is not allowed or the turned-off challenge resource verification. That catches a change made earlier; it does not catch a change that
    /// another thread makes at the very moment a client is built from the options.
    /// </para>
    /// </summary>
    public Action<AzureClientKind, ClientOptions>? ConfigureClientOptions { get; set; }

    /// <summary>
    /// Gets what to scan. An empty list means <see cref="AzureScanTarget.AllSubscriptions"/>. A target that appears twice is scanned once.
    /// Only <c>AzureScanProvider</c> uses this list; <c>AzureKeyVaultScanner</c> ignores it, but the entries are still validated.
    /// </summary>
    public IList<AzureScanTarget> Targets { get; } = [];

    /// <summary>
    /// Gets or sets how many Key Vaults are read at the same time within one scope. It must be at least 1. The default is 4.
    /// The scan engine runs several scopes at once too (<c>ScanEngineOptions.MaxConcurrentScopes</c> limits how many), so the product of the two numbers is the upper bound
    /// of the vaults that are read at the same time.
    /// Only <c>AzureScanProvider</c> uses it; <c>AzureKeyVaultScanner</c> ignores it, but the value is still validated.
    /// </summary>
    public int MaxConcurrentVaults { get; set; } = 4;

    /// <summary>
    /// Gets or sets a value indicating whether to probe the TLS endpoints that the scan found, to measure which key exchange they negotiate. The default is <see langword="false"/>: nothing is probed
    /// unless this is set.
    /// <para>
    /// The probe is not an Azure request and does not go through the read-only guard, so it has limits of its own. It connects only to host names that the scan found in the customer's own resources
    /// (the host names of App Service and Functions sites, and of Azure Front Door endpoints), on port 443 and no other port, from the machine that runs the scan. Each host gets two connections, one after
    /// the other, with no retry. On each it sends one TLS ClientHello with no key in it, reads the first record of the reply (a HelloRetryRequest, a ServerHello or an alert) and closes the connection.
    /// It never completes a handshake, sends application data, follows a redirect (it does not speak HTTP) or reads more than that one record. At most 4 hosts are probed at the same time within a scope (the engine runs several scopes at once), and a connection attempt takes at most 5 seconds (at most 3 addresses, IPv4 first) and each probe at most 10 seconds.
    /// A custom domain can resolve to infrastructure of someone else, and a TLS-inspecting proxy on the path answers instead of the server: the probe measures whatever answers on the name. A host that cannot be measured (it does not resolve, refuses, times out, answers with an alert or is not TLS) is reported as skipped and makes the scan incomplete.
    /// The Azure requests it adds are two Resource Graph queries for the host names (one for sites, one for Front Door endpoints), which need <c>Microsoft.Web/sites/read</c> and <c>Microsoft.Cdn/profiles/afdendpoints/read</c> (the Reader role).
    /// </para>
    /// </summary>
    public bool ProbeTls { get; set; }

    // Tests set 2 to make Resource Graph answer in several pages. null: do not send a page size.
    internal int? ResourceGraphPageSize { get; set; }
}

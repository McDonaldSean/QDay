// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Runtime.CompilerServices;

using Azure.Core;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

using QDay.Azure.Internal;
using QDay.Core.Model;
using QDay.Core.Scoring;

namespace QDay.Azure;

/// <summary>
/// Lists the Key Vaults of a subscription and reads the certificates and the keys of a vault, for a program that wants to walk the vaults itself.
/// A vault can be read in two ways: <c>GetCertificatesAsync</c> returns every certificate that was read, each with its verdict (<see cref="ScannedCertificate.IsQuantumSafe"/>)
/// and its findings, and <c>GetVulnerableCertificatesAsync</c> is the shortcut for only the certificates that have a finding. You name the scope (the subscription); QDay finds what it inspects (the vaults) and inspects it. A program that already has a vault URI,
/// from the Azure SDK, from configuration or from infrastructure code, skips the listing and passes the URI. <c>GetKeysAsync</c> does the same for the keys of a vault (RSA and elliptic-curve keys that wrap data or sign),
/// and leaves out the key that backs each certificate, which the certificate carries.
/// </summary>
/// <remarks>
/// <para>
/// The scanner only reads. It builds its own clients, so that every request goes through the read-only guard, and it never accepts a client from
/// the caller. It reads the public part of each certificate and of each key and never a secret or a private key. Listing subscriptions is left to the Azure SDK
/// (<c>ArmClient.GetSubscriptions()</c>), where QDay would add nothing.
/// </para>
/// <para>
/// A scanner is safe for concurrent use and holds nothing that needs to be disposed. Its settings are copied when it is created, so changing
/// the <see cref="AzureScanOptions"/> object afterwards has no effect. (That is about the options object. The client options that the
/// <see cref="AzureScanOptions.ConfigureClientOptions"/> callback received are another matter: see its documentation.) <see cref="AzureScanOptions.Targets"/> and <see cref="AzureScanOptions.MaxConcurrentVaults"/>
/// are checked but not used: the caller walks the vaults.
/// </para>
/// </remarks>
public sealed class AzureKeyVaultScanner
{
    private readonly AzureSettings _settings;
    private readonly AzureClientFactory _clients;
    private readonly TenantCache _tenants;
    private readonly ResourceGraphClient _graph;
    private readonly KeyVaultCertificateReader _reader;
    private readonly KeyVaultKeyReader _keyReader;
    private readonly FindingEvaluator _evaluator;
    private readonly ILogger _logger;

    /// <summary>Initializes a new instance of the <see cref="AzureKeyVaultScanner"/> class that uses a credential and the defaults for everything else.</summary>
    /// <param name="credential">The credential for both Resource Manager and Key Vault.</param>
    /// <exception cref="ArgumentNullException"><paramref name="credential"/> is <see langword="null"/>.</exception>
    public AzureKeyVaultScanner(TokenCredential credential)
        : this(OptionsFor(credential))
    {
    }

    /// <summary>Initializes a new instance of the <see cref="AzureKeyVaultScanner"/> class. It checks the options and sends no request.</summary>
    /// <param name="options">The options, or <see langword="null"/> for the defaults, which sign in with <c>DefaultAzureCredential</c> in the public cloud. They are copied.</param>
    /// <param name="evaluator">Scores the certificates, or <see langword="null"/> for the default weights and the system clock.</param>
    /// <param name="loggerFactory">Creates the logger, or <see langword="null"/> for no logging. Nothing from a service error message is ever logged.</param>
    /// <exception cref="ArgumentException">The options are not valid, for example an <see cref="AzureScanOptions.ArmEnvironment"/> that is not a built-in one and comes without a <see cref="AzureScanOptions.KeyVaultDnsSuffix"/> or without a <see cref="AzureScanOptions.Credential"/>.</exception>
    /// <exception cref="InvalidOperationException">The <see cref="AzureScanOptions.ConfigureClientOptions"/> callback left a client option in a state that is not allowed, for example another <c>ArmClientOptions.Environment</c>.</exception>
    public AzureKeyVaultScanner(AzureScanOptions? options = null, FindingEvaluator? evaluator = null, ILoggerFactory? loggerFactory = null)
    {
        _settings = AzureSettings.Create(options ?? new AzureScanOptions());
        _clients = new AzureClientFactory(_settings);
        _tenants = new TenantCache(_clients.ArmClient);
        _graph = new ResourceGraphClient(_tenants, _settings.ResourceGraphPageSize);
        _reader = new KeyVaultCertificateReader(_clients);
        _keyReader = new KeyVaultKeyReader(_clients);
        _evaluator = evaluator ?? new FindingEvaluator();
        _logger = loggerFactory?.CreateLogger("QDay.Azure.KeyVaultScanner") ?? NullLogger.Instance;
    }

    /// <summary>
    /// Lists the Key Vaults of a subscription with Resource Graph, in the order the service returns them. A subscription that the caller cannot see gives an empty list.
    /// </summary>
    /// <param name="subscriptionId">The subscription ID, a GUID written with hyphens and nothing around it. It is checked when this method is called, not when the enumeration starts.</param>
    /// <param name="cancellationToken">Cancels the listing.</param>
    /// <returns>The vaults. Enumerating sends the request.</returns>
    /// <exception cref="ArgumentException"><paramref name="subscriptionId"/> is not a GUID in the <c>D</c> format.</exception>
    /// <exception cref="InvalidDataException">An answer of the service could not be read (for example it is not JSON), or the service says the list is incomplete. The message is fixed text: it holds nothing of the answer.</exception>
    /// <remarks>
    /// A failure of the service is the Azure SDK's exception, unchanged, except that an answer that cannot be read is an <see cref="InvalidDataException"/>
    /// (the SDK's own exception can quote the body). When the service says the list is incomplete, the vaults it did return are yielded
    /// first and then an <see cref="InvalidDataException"/> says that the list is incomplete. A row whose text is longer than 2,048 characters or holds a control
    /// character is read as if that text were not there, and a row without an <c>id</c> is dropped.
    /// A failure of the credential is not an answer of the service: an <c>AuthenticationFailedException</c> of the credential is thrown as it is, and an exception of the credential that would
    /// otherwise be taken for an answer that cannot be read is thrown as an <c>AuthenticationFailedException</c> with the credential's exception as its inner exception.
    /// A caller that cancelled gets an <see cref="OperationCanceledException"/> also when the request in flight came back with a failure of the service, the network or
    /// the credential, or with an answer that could not be read (an <see cref="InvalidOperationException"/> or an <see cref="ArgumentException"/> out of the SDK counts as one).
    /// Any other exception and a refusal of the read-only guard are thrown as they are, also when the caller cancelled. One case is different: the lookup of the tenant is
    /// shared between calls and goes on without a caller that cancelled while another call still waits for it, so a failure that happens in it after that (a refusal of the guard,
    /// a list without a tenant, any other exception) is not thrown by this call: the next call gets it. When the last call that waited for the lookup has cancelled, the lookup is
    /// cancelled and forgotten, and nothing of it is reported to anyone. A list of more than 1,000 pages is read to its 1,000th page only and ends as incomplete, like a list that the service says is incomplete.
    /// </remarks>
    public IAsyncEnumerable<AzureKeyVault> GetKeyVaultsAsync(string subscriptionId, CancellationToken cancellationToken = default)
    {
        if (!GuidText.TryNormalize(subscriptionId, out var normalized))
        {
            throw new ArgumentException("The subscription ID must be a GUID written with hyphens, such as 00000000-0000-0000-0000-000000000000.", nameof(subscriptionId));
        }

        return ListVaultsAsync(normalized, cancellationToken);
    }

    /// <summary>
    /// Reads the certificates of a vault, scores them and returns those that have a finding at or above <paramref name="minimumPriority"/>.
    /// </summary>
    /// <param name="vault">The vault, from <see cref="GetKeyVaultsAsync"/> or <see cref="AzureKeyVault.FromUri"/>.</param>
    /// <param name="minimumPriority">The lowest priority of a finding that makes a certificate worth reporting. The default reports every certificate that has a finding.</param>
    /// <param name="cancellationToken">Cancels the reading.</param>
    /// <returns>What was found. See <see cref="KeyVaultCertificateScan"/>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="vault"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="minimumPriority"/> is not a defined value.</exception>
    /// <exception cref="ArgumentException">The vault URI is not a Key Vault URI of the environment of this scanner.</exception>
    /// <exception cref="InvalidOperationException">The client options that the <see cref="AzureScanOptions.ConfigureClientOptions"/> callback received were changed afterwards to a state that is not allowed (for example the <c>Authorization</c> header is now logged).</exception>
    /// <remarks>
    /// <para>
    /// A failure of the service, the network or the credential does not throw: it is in <see cref="KeyVaultCertificateScan.Skipped"/> and
    /// <see cref="KeyVaultCertificateScan.IsComplete"/> is <see langword="false"/>.
    /// An empty <see cref="KeyVaultCertificateScan.Certificates"/> list therefore means that nothing is of concern only when <see cref="KeyVaultCertificateScan.IsComplete"/> is <see langword="true"/>.
    /// A vault without a <see cref="AzureKeyVault.VaultUri"/> is not contacted: the result is not complete and has one skipped entry.
    /// An answer that cannot be read (a body that is not JSON, a value of the wrong type, a certificate that is not valid base64) is a skipped entry too:
    /// the vault when it is the list, the certificate when it is one certificate. A list that links to itself or that is longer than 100,000 names ends in a skipped entry for the vault.
    /// Cancellation, a request or a token request that the read-only guard refused, and the <see cref="InvalidOperationException"/> above are thrown.
    /// A caller that cancelled gets an <see cref="OperationCanceledException"/> also when the request in flight came back with a failure of the service, the network or the
    /// credential, or with an answer that could not be read (an <see cref="InvalidOperationException"/> or an <see cref="ArgumentException"/> out of the SDK counts as one),
    /// and also when the SDK's retries ran out with an aggregate of such failures. Any other exception and a refusal of the read-only guard are thrown as they are,
    /// also when the caller cancelled.
    /// </para>
    /// <para>
    /// A credential that fails with an <c>AuthenticationFailedException</c>, or with an exception that would otherwise be taken for an answer that cannot be read
    /// (an <see cref="InvalidOperationException"/>, for example, also inside an <see cref="AggregateException"/> that ends in one), gives a skipped vault
    /// (<c>AuthenticationFailed</c>). A network failure or a timeout of the credential gives a skipped vault (<c>Unreachable</c>), like the same failure of the service.
    /// Only what QDay does not know (a bug of the credential) is thrown as it is.
    /// </para>
    /// <para>
    /// A vault whose authentication challenge names a resource that the vault's host does not belong to (for example the Resource Manager) is refused by the Key Vault client
    /// itself, before the credential is asked: that vault is a skipped entry (<c>Error</c>, <c>UnreadableResponse</c>) and the result is not complete. A challenge that passes
    /// that check but asks for another scope than the vault's is refused by QDay and throws a <see cref="ReadOnlyGuardException"/>. In neither case is the credential asked.
    /// </para>
    /// </remarks>
    public Task<KeyVaultCertificateScan> GetVulnerableCertificatesAsync(AzureKeyVault vault, FindingPriority minimumPriority = FindingPriority.Info, CancellationToken cancellationToken = default) =>
        StartRead(vault, minimumPriority, onlyWithFindings: true, cancellationToken);

    /// <summary>
    /// Reads the certificates of the vault with this URI. It is exactly <see cref="GetVulnerableCertificatesAsync(AzureKeyVault, FindingPriority, CancellationToken)"/>
    /// of <see cref="AzureKeyVault.FromUri"/>, and sends no request to Resource Manager.
    /// </summary>
    /// <param name="vaultUri">The vault URI, for example <c>https://{name}.vault.azure.net</c>.</param>
    /// <param name="minimumPriority">The lowest priority of a finding that makes a certificate worth reporting.</param>
    /// <param name="cancellationToken">Cancels the reading.</param>
    /// <returns>What was found. A failure of the service, the network or the credential is in <see cref="KeyVaultCertificateScan.Skipped"/>, not an exception.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="vaultUri"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="vaultUri"/> is not a Key Vault URI of the environment of this scanner.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="minimumPriority"/> is not a defined value.</exception>
    /// <exception cref="InvalidOperationException">The client options that the <see cref="AzureScanOptions.ConfigureClientOptions"/> callback received were changed afterwards to a state that is not allowed.</exception>
    /// <remarks>An answer that cannot be read is a skipped entry too; see the other overload.</remarks>
    public Task<KeyVaultCertificateScan> GetVulnerableCertificatesAsync(Uri vaultUri, FindingPriority minimumPriority = FindingPriority.Info, CancellationToken cancellationToken = default) =>
        GetVulnerableCertificatesAsync(AzureKeyVault.FromUri(vaultUri), minimumPriority, cancellationToken);

    /// <summary>
    /// Reads the certificates of a vault and returns every certificate that was read, each with its verdict (<see cref="ScannedCertificate.IsQuantumSafe"/> and
    /// <see cref="ScannedCertificate.Safety"/>) and all of its findings. A certificate that is quantum-safe is in the list, with no finding.
    /// </summary>
    /// <param name="vault">The vault, from <see cref="GetKeyVaultsAsync"/> or <see cref="AzureKeyVault.FromUri"/>.</param>
    /// <param name="cancellationToken">Cancels the reading.</param>
    /// <returns>
    /// What was read. See <see cref="KeyVaultCertificateScan"/>. <see cref="KeyVaultCertificateScan.Certificates"/> holds every certificate that was read, highest score first, then by name (ordinal),
    /// so that the certificates without a finding come last. <see cref="KeyVaultCertificateScan.CertificatesExamined"/> equals the number of certificates in that list.
    /// </returns>
    /// <exception cref="ArgumentNullException"><paramref name="vault"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">The vault URI is not a Key Vault URI of the environment of this scanner.</exception>
    /// <exception cref="InvalidOperationException">The client options that the <see cref="AzureScanOptions.ConfigureClientOptions"/> callback received were changed afterwards to a state that is not allowed (for example the <c>Authorization</c> header is now logged).</exception>
    /// <remarks>
    /// <para>
    /// The vault is read exactly as <see cref="GetVulnerableCertificatesAsync(AzureKeyVault, FindingPriority, CancellationToken)"/> reads it: the same requests in the same order, the same checks of the arguments,
    /// and the same handling of failures, skipped entries, cancellation and the read-only guard. See the remarks of that method. The one difference is the result: that method leaves out the certificates without a finding, so what its remarks say about an empty list (that nothing is of concern) holds for that method only.
    /// </para>
    /// <para>
    /// An empty <see cref="KeyVaultCertificateScan.Certificates"/> list of a scan whose <see cref="KeyVaultCertificateScan.IsComplete"/> is <see langword="true"/> means an empty vault.
    /// </para>
    /// <para>
    /// The verdict comes from the algorithms of the certificate, its public key and its signature, and not from the findings. It says whether a certificate is safe.
    /// The score and the priority say which certificate to migrate first. See <c>docs/scoring.md</c>.
    /// </para>
    /// </remarks>
    public Task<KeyVaultCertificateScan> GetCertificatesAsync(AzureKeyVault vault, CancellationToken cancellationToken = default) =>
        StartRead(vault, FindingPriority.Info, onlyWithFindings: false, cancellationToken);

    /// <summary>
    /// Reads the certificates of the vault with this URI and returns every certificate that was read. It is exactly
    /// <see cref="GetCertificatesAsync(AzureKeyVault, CancellationToken)"/> of <see cref="AzureKeyVault.FromUri"/>, and sends no request to Resource Manager.
    /// </summary>
    /// <param name="vaultUri">The vault URI, for example <c>https://{name}.vault.azure.net</c>.</param>
    /// <param name="cancellationToken">Cancels the reading.</param>
    /// <returns>What was read. A failure of the service, the network or the credential is in <see cref="KeyVaultCertificateScan.Skipped"/>, not an exception.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="vaultUri"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="vaultUri"/> is not a Key Vault URI of the environment of this scanner.</exception>
    /// <exception cref="InvalidOperationException">The client options that the <see cref="AzureScanOptions.ConfigureClientOptions"/> callback received were changed afterwards to a state that is not allowed.</exception>
    /// <remarks>An answer that cannot be read is a skipped entry too; see <see cref="GetCertificatesAsync(AzureKeyVault, CancellationToken)"/> and the remarks of <see cref="GetVulnerableCertificatesAsync(AzureKeyVault, FindingPriority, CancellationToken)"/>.</remarks>
    public Task<KeyVaultCertificateScan> GetCertificatesAsync(Uri vaultUri, CancellationToken cancellationToken = default) =>
        GetCertificatesAsync(AzureKeyVault.FromUri(vaultUri), cancellationToken);

    /// <summary>
    /// Is each key of this vault safe against a quantum computer? Reads the keys of a vault, scores them and returns every key that was read, each with its verdict (<see cref="ScannedKey.IsQuantumSafe"/> and
    /// <see cref="ScannedKey.Safety"/>) and its findings (at most one: a key is one thing to migrate). A key that is quantum-safe is in the list, with no finding. A key that backs a Key Vault certificate is not read and is not in the list: the certificate carries it,
    /// and <see cref="KeyVaultKeyScan.CertificateKeysSkipped"/> counts it.
    /// </summary>
    /// <param name="vault">The vault, from <see cref="GetKeyVaultsAsync"/> or <see cref="AzureKeyVault.FromUri"/>.</param>
    /// <param name="cancellationToken">Cancels the reading.</param>
    /// <returns>
    /// What was read. See <see cref="KeyVaultKeyScan"/>. <see cref="KeyVaultKeyScan.Keys"/> holds every key that was read, highest score first, then by name (ordinal), so that the keys that are not quantum-safe come first, in the
    /// order to migrate, and a key without a finding comes last. <see cref="KeyVaultKeyScan.KeysExamined"/> equals the number of keys in that list.
    /// </returns>
    /// <exception cref="ArgumentNullException"><paramref name="vault"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">The vault URI is not a Key Vault URI of the environment of this scanner.</exception>
    /// <exception cref="InvalidOperationException">The client options that the <see cref="AzureScanOptions.ConfigureClientOptions"/> callback received were changed afterwards to a state that is not allowed (for example the <c>Authorization</c> header is now logged).</exception>
    /// <remarks>
    /// <para>
    /// The vault is read as <see cref="GetCertificatesAsync(AzureKeyVault, CancellationToken)"/> reads it, with the same handling of failures, skipped entries, cancellation and the read-only guard (see the remarks of
    /// <see cref="GetVulnerableCertificatesAsync(AzureKeyVault, FindingPriority, CancellationToken)"/>): a failure of the service, the network or the credential does not throw, it is in <see cref="KeyVaultKeyScan.Skipped"/> and
    /// <see cref="KeyVaultKeyScan.IsComplete"/> is <see langword="false"/>. The skipped entry of a vault whose keys could not be listed has the type <c>Microsoft.KeyVault/vaults/keys</c> and the resource ID of the vault; a key that could not be read is a skipped entry
    /// of its own, and the rest of the vault is still read. The only requests are the list of the keys and the read of each standalone key (the current version). The vault needs the data-plane permission to list and get keys.
    /// </para>
    /// <para>
    /// The verdict comes from the algorithm of the key (RSA and elliptic-curve keys are broken by a quantum computer; a key type that QDay does not recognise is never called safe), and the finding from the most exposed thing the key may be used for:
    /// a key that wraps or encrypts is confidentiality exposure, a key that only signs is authentication. A key that may wrap and may also sign is scored for wrapping. See <c>docs/scoring.md</c>.
    /// </para>
    /// </remarks>
    public Task<KeyVaultKeyScan> GetKeysAsync(AzureKeyVault vault, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(vault);
        return ReadKeysAsync(vault, HostOf(vault), cancellationToken);
    }

    /// <summary>
    /// Reads the keys of the vault with this URI and returns every key that was read. It is exactly <see cref="GetKeysAsync(AzureKeyVault, CancellationToken)"/> of <see cref="AzureKeyVault.FromUri"/>, and sends no request to Resource Manager.
    /// </summary>
    /// <param name="vaultUri">The vault URI, for example <c>https://{name}.vault.azure.net</c>.</param>
    /// <param name="cancellationToken">Cancels the reading.</param>
    /// <returns>What was read. A failure of the service, the network or the credential is in <see cref="KeyVaultKeyScan.Skipped"/>, not an exception.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="vaultUri"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="vaultUri"/> is not a Key Vault URI of the environment of this scanner.</exception>
    /// <exception cref="InvalidOperationException">The client options that the <see cref="AzureScanOptions.ConfigureClientOptions"/> callback received were changed afterwards to a state that is not allowed.</exception>
    /// <remarks>An answer that cannot be read is a skipped entry too; see <see cref="GetKeysAsync(AzureKeyVault, CancellationToken)"/>.</remarks>
    public Task<KeyVaultKeyScan> GetKeysAsync(Uri vaultUri, CancellationToken cancellationToken = default) =>
        GetKeysAsync(AzureKeyVault.FromUri(vaultUri), cancellationToken);

    private static AzureScanOptions OptionsFor(TokenCredential credential)
    {
        ArgumentNullException.ThrowIfNull(credential);
        return new AzureScanOptions { Credential = credential };
    }

    private async IAsyncEnumerable<AzureKeyVault> ListVaultsAsync(string subscriptionId, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var result = await _graph.QueryAsync(ResourceGraphQueries.Vaults, [subscriptionId], cancellationToken).ConfigureAwait(false);

        var vaults = new List<VaultRecord>(result.Rows.Count);
        var dropped = 0;
        foreach (var row in result.Rows)
        {
            if (VaultRecord.TryRead(row, _settings.Environment, out var record))
            {
                vaults.Add(record);
            }
            else
            {
                dropped++;
            }
        }

        if (dropped > 0)
        {
            AzureLog.RowsDropped(_logger, dropped);
        }

        AzureLog.VaultsDiscovered(_logger, vaults.Count, 1);

        foreach (var record in vaults)
        {
            yield return new AzureKeyVault
            {
                Name = record.Name,
                VaultUri = record.VaultUri,
                ResourceId = record.Id,
                SubscriptionId = record.SubscriptionId,
                ResourceGroup = record.ResourceGroup,
                Location = record.Location,
                TenantId = record.TenantId,
                UsesRbacAuthorization = record.RbacAuthorization,
                PublicNetworkAccess = record.PublicNetworkAccess,
                NetworkDefaultAction = record.NetworkDefaultAction,
            };
        }

        if (result.Truncated)
        {
            throw new InvalidDataException("Resource Graph did not return every Key Vault of the subscription, so the list is incomplete.");
        }
    }

    // Both public ways of reading a vault come here, so that they check the arguments and read the vault in the same way. They differ only in what they keep.
    private Task<KeyVaultCertificateScan> StartRead(AzureKeyVault vault, FindingPriority minimumPriority, bool onlyWithFindings, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(vault);
        if (!Enum.IsDefined(minimumPriority))
        {
            throw new ArgumentOutOfRangeException(nameof(minimumPriority), minimumPriority, "The priority is not a defined value.");
        }

        return ReadVaultAsync(vault, HostOf(vault), minimumPriority, onlyWithFindings, cancellationToken);
    }

    // The host of the vault URI, checked against the environment; empty for a vault without a URI, which is not contacted.
    private string HostOf(AzureKeyVault vault)
    {
        string host = string.Empty;
        if (vault.VaultUri is not null && !VaultNames.TryParseVaultUri(vault.VaultUri, _settings.Environment, out host))
        {
            throw new ArgumentException(
                "The vault URI is not the URI of a Key Vault of the environment this scanner is set up for. It must be https on the default port, with no user information, path, query or fragment.",
                nameof(vault));
        }

        return host;
    }

    private static VaultToRead ToRead(AzureKeyVault vault, string host) => new()
    {
        VaultUri = new Uri("https://" + host + "/"),
        ScopeId = vault.SubscriptionId is { Length: > 0 } subscriptionId
            ? "/subscriptions/" + subscriptionId.ToLowerInvariant()
            : "https://" + host,
        ArmId = vault.ResourceId,
        TenantId = vault.TenantId,
        Location = vault.Location,
        PublicNetworkAccess = vault.PublicNetworkAccess,
    };

    private async Task<KeyVaultCertificateScan> ReadVaultAsync(AzureKeyVault vault, string host, FindingPriority minimumPriority, bool onlyWithFindings, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (vault.VaultUri is null)
        {
            return new KeyVaultCertificateScan
            {
                Vault = vault,
                IsComplete = false,
                CertificatesExamined = 0,
                Certificates = [],
                Skipped =
                [
                    new SkippedResource
                    {
                        ProviderName = _settings.ProviderName,
                        ResourceId = vault.ResourceId ?? vault.Name,
                        ResourceType = "Microsoft.KeyVault/vaults",
                        Reason = SkipReason.Unsupported,
                        ErrorCode = "InvalidVaultUri",
                    },
                ],
            };
        }

        var read = await _reader.ReadAsync(ToRead(vault, host), _logger, cancellationToken).ConfigureAwait(false);

        var certificates = new List<ScannedCertificate>();
        foreach (var asset in read.Assets)
        {
            var findings = CertificateOrdering.OrderFindings(_evaluator.Evaluate(asset).Where(finding => finding.Priority >= minimumPriority));

            if (findings.Count > 0 || !onlyWithFindings)
            {
                certificates.Add(new ScannedCertificate { Asset = asset, Findings = findings });
            }
        }

        var ordered = CertificateOrdering.OrderCertificates(certificates);

        return new KeyVaultCertificateScan
        {
            Vault = vault,
            IsComplete = read.Completed && read.Skipped.Count == 0,
            CertificatesExamined = read.Assets.Count,
            Certificates = ordered,
            Skipped = read.Skipped,
        };
    }

    private async Task<KeyVaultKeyScan> ReadKeysAsync(AzureKeyVault vault, string host, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (vault.VaultUri is null)
        {
            return new KeyVaultKeyScan
            {
                Vault = vault,
                IsComplete = false,
                KeysExamined = 0,
                Keys = [],
                CertificateKeysSkipped = 0,
                Skipped =
                [
                    new SkippedResource
                    {
                        ProviderName = _settings.ProviderName,
                        ResourceId = vault.ResourceId ?? vault.Name,
                        ResourceType = "Microsoft.KeyVault/vaults/keys",
                        Reason = SkipReason.Unsupported,
                        ErrorCode = "InvalidVaultUri",
                    },
                ],
            };
        }

        var read = await _keyReader.ReadAsync(ToRead(vault, host), _logger, cancellationToken).ConfigureAwait(false);

        var keys = new List<ScannedKey>();
        foreach (var asset in read.Assets)
        {
            keys.Add(new ScannedKey { Asset = asset, Findings = CertificateOrdering.OrderFindings(_evaluator.Evaluate(asset)) });
        }

        return new KeyVaultKeyScan
        {
            Vault = vault,
            IsComplete = read.Completed && read.Skipped.Count == 0,
            KeysExamined = read.Assets.Count,
            Keys = CertificateOrdering.OrderKeys(keys),
            Skipped = read.Skipped,
            CertificateKeysSkipped = read.CertificateKeysSkipped,
        };
    }
}

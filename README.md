# QDay

[![NuGet version of QDay.Azure][badge-azure]][nuget-azure]

QDay is an open-source .NET scanner for post-quantum cryptography (PQC) readiness. It finds
the certificates and keys in Azure Key Vault, the TLS listener certificates of Azure
Application Gateways and the key exchange of their HTTPS listeners that a quantum computer will
break, says for each one whether it is safe, and ranks what to migrate first. QDay never changes
anything. With the opt-in `--probe-tls` it also sends TLS greetings to your discovered host names,
to measure which key exchange those endpoints negotiate.

Find what breaks on Q-Day.

## Why

Q-Day is the day a quantum computer is able to break RSA and elliptic-curve cryptography. The
certificates and keys that depend on those algorithms then stop protecting anything. Data that
is recorded today can be decrypted on that day, so the risk starts before the day arrives.

Getting ready begins with an inventory: which certificates and keys are affected, where they
are, and which ones matter most. Most teams do not have that list. QDay builds it.

For each certificate and key it finds, QDay answers two questions:

1. **Is it quantum-safe?** Yes or no, with the reason.
2. **What do I migrate first?** A score and a priority that rank what is not safe.

## Status

QDay is early: a version that starts with 0 may still change in ways that break your code. The
libraries are on nuget.org; the `qday` command is not packaged yet, so you run it from source.
The [release notes][releases] say what is in each release.

What it scans today:

| Cloud | What | Found |
| --- | --- | --- |
| Azure | Key Vault certificates | The public key and the signature algorithm of each certificate |
| Azure | Key Vault keys | The key type, its size or curve, and what the key is allowed to do |
| Azure | Application Gateway listener certificates | The public key and the signature algorithm of the end-entity certificate of each TLS listener certificate |
| Azure | Application Gateway HTTPS listeners | The TLS policy that applies to each listener (its own SSL profile, the policy of the gateway or the default), the lowest TLS version, whether TLS 1.3 is possible and the weakest key exchange it allows (RSA, DHE or ECDHE) |
| Azure | TLS key exchange of App Service, Functions and Front Door endpoints (opt-in, `--probe-tls`) | The key exchange group each host name negotiates, and whether it supports a post-quantum hybrid group |

What QDay does not look at yet, so that a clean result is not read as more than it is:

- Vaults that the credential may not read. Azure lists only the vaults the caller has read
  access to, and nothing says that another one is missing. Resource Graph likewise leaves out
  the Application Gateways that the credential cannot read.
- Keys in a Managed HSM. Only Key Vaults are scanned.
- Application Gateways beyond their TLS listener certificates and the TLS policies of their HTTPS
  listeners: the trusted root, trusted client and authentication certificates, and Application Gateway for
  Containers. A gateway is found through a subscription or a management group, never through `--vault`.
- What a listener really negotiates. QDay reads the TLS policy from the configuration, and the TLS
  probe does not measure gateway listeners yet. The documentation of Application Gateway names no post-quantum key exchange for any
  policy (checked 2026-12-12), so each HTTPS listener is reported with a quantum-vulnerable key
  exchange. The lowest TLS version is recorded for each listener but has no finding of its own. The
  TLS connection from the gateway to its backend is not covered, and the TLS and TCP proxy listeners
  (`properties.listeners`) are not read yet.
- The policy of a listener that no policy is set for. QDay does not guess which default applies, so
  such a listener is skipped (`DefaultPolicyNotReported`) and the scan is Partial when the gateway does
  not report its default policy, which older gateways may not. Setting an explicit policy resolves it.
- Azure Front Door as such, apart from the host name of an endpoint that the TLS probe measures. A certificate of your own on Front Door must come from Key Vault, so
  the Key Vault scan judges it there; Front Door's managed certificates are Azure's to renew. What
  is missing is only which Front Door profile serves a vault certificate.
- The TLS probe only looks at the host names of App Service and Functions sites and of Front Door endpoints. Not yet: the custom
  domains of Front Door (they are not in Resource Graph), deployment slots, and the listener host names of Application Gateways. It
  measures the key exchange only: not the certificate, the cipher suites or the TLS policy.
- Other Azure services, the TLS settings of other services (the TLS key exchange policy of Azure
  Front Door is not read yet), and other clouds. AWS is planned.
- Certificates and keys that are stored as Key Vault secrets (PEM or PFX files).
- Older versions of a certificate or key, certificates that are still pending, and deleted
  items. The current version of each certificate and key is read.
- The certificates of the issuers. The verdict of a certificate covers its own key and the
  signature on it, not the chain above it. For a listener certificate that Azure returns with its
  chain, only the end-entity certificate is reported.
- Symmetric keys. A key that is neither RSA nor elliptic curve is reported as Unknown.

## It only reads

QDay never changes a resource. It does not read secrets and it does not read private keys.
Every request it sends goes through a guard that allows a fixed list of reads and refuses
everything else. `qday permissions` prints the exact permissions a scan needs. Besides the
permissions for Key Vault, a scan of a subscription needs `Microsoft.Network/applicationGateways/read`
on it, which the `Reader` role covers. QDay reads the gateways, with their TLS policies and listeners,
through Azure Resource Graph and never sends a request to a gateway, though it may read a certificate from a vault that a gateway names. Each batch of up to 100 subscriptions sends two Resource
Graph queries: one for the vaults and one for the gateways.

A listener certificate that comes from Key Vault has no public data on the gateway, only the secret ID
of the certificate. QDay reads the public part of that certificate from the vault the gateway names, with
the same Key Vault certificate read permission as the Key Vault scan (`Microsoft.KeyVault/vaults/certificates/read`),
also when the vault is outside the subscriptions that are scanned. It never requests the secret. The same
certificate then appears both under the vault and under the gateway. When that vault cannot be read (no
permission, a network rule, a secret that is not a certificate), the listener certificate is reported as
skipped, with the reason. Each such certificate is read once per run, however many gateways use it.

### The opt-in TLS probe

Certificates alone do not show what a server really negotiates, and recorded traffic can be decrypted later once its key
exchange is broken, so the key exchange is the urgent part ("harvest now, decrypt later"). `--probe-tls` measures it. It is
**off by default**, and it is the one thing in QDay that is not a request to Azure: it connects from the machine that runs the
scan to your own TLS endpoints. It has limits of its own, and the Azure read-only guard is untouched:

- It connects only to host names that the scan found in the subscriptions it scans: the host names of App Service and Functions
  sites and of Azure Front Door endpoints. Never to an IP address (in any notation), a wildcard, the Kudu (`scm`) site of an App
  Service or any other name. Port 443 only. It does not connect to loopback, link-local, multicast, reserved or unspecified addresses,
  or to the address of the Azure wire server. Private addresses (RFC 1918, `100.64.0.0/10`, unique local) are allowed on purpose:
  a custom domain can point to an internal address, and the probe then connects there.
- Each host gets two connections, one after the other: the first offers only the hybrid post-quantum groups, the second offers
  them first and then the classical groups. On each it sends one TLS ClientHello that holds no key, reads the first record of the
  reply (a HelloRetryRequest that names the group the server selected, a ServerHello or an alert) and closes.
- It never completes a handshake, sends application data or follows a redirect (it does not speak HTTP), reads more than that
  one record (at most 16 KiB), or retries. A host that did not answer the first connection is not asked again.
- At most 4 hosts per scope at a time, at most 1000 hosts per scope. A name is tried at its IPv4 addresses first and then at its
  IPv6 addresses, at most 3 addresses, 5 seconds for each connection attempt and 10 seconds for the whole probe (name lookup
  included). The worst case for one scope is therefore 1000 hosts x 2 probes x 10 seconds / 4 hosts at a time, about 83 minutes; a
  host that does not answer the first probe is not asked a second time.
- A custom domain can resolve to infrastructure that is not yours (a CDN or a web application firewall), so the probe measures
  whatever answers on that name. A TLS-inspecting proxy between the machine that runs the scan and the host answers instead of
  the server, and the result is then the proxy's.
- A host that cannot be measured (it does not resolve, refuses, times out, answers with an alert or is not TLS) is listed as not
  read, with a code, and makes the scan incomplete, like a vault that cannot be read. A private endpoint that your machine cannot
  reach shows up this way, so run the probe from a machine that can.

The sites and the endpoints are found with two more Resource Graph queries, one for each (the `Reader` role covers them). [docs/scoring.md][scoring]
says how a reply becomes an asset and a verdict.

## Run a scan

You need the [.NET 10 SDK](https://dotnet.microsoft.com/download) and the Azure CLI.

```
az login
dotnet run --project src/QDay.Cli -- scan --subscription <subscription-id>
```

Example output. The names are made up.

```
Scan status: Complete
Quantum-safe: 0 of 4 assets
Scopes: 1   Findings: 4
Migrate first: critical 1, high 1, medium 2, low 0, info 0

Dated milestones (assets each one applies to; an asset can count for several):
  2030-12-31  0  SHA-1 and 224-bit hashes disallowed after 2030                  Systems that follow NIST standards (US federal systems and FIPS-validated modules)
  2030-12-31  4  Quantum-vulnerable public-key algorithms deprecated after 2030  Systems that follow NIST standards (US federal systems and FIPS-validated modules)
  2030-12-31  1  Post-quantum key establishment by 2030-12-31                    US federal high value assets and high-impact systems
  2031-12-31  3  Post-quantum digital signatures by 2031-12-31                   US federal high value assets and high-impact systems
  2035-12-31  4  Quantum-vulnerable public-key algorithms disallowed after 2035  Systems that follow NIST standards (US federal systems and FIPS-validated modules)
Assets that are not quantum-safe and have no dated milestone: 0
Deprecated means use is discouraged and carries risk; disallowed means it may no longer be used under that standard. A date "after 2030" is shown as 2030-12-31: the status starts on 2031-01-01.
The milestones for US federal systems apply only to US federal high value assets and high-impact systems, not to national security systems.
They do not change the findings or the scores, and they are not a statement of compliance.
Dates as published in these sources; QDay's list was last updated 2026-12-12:
  NIST IR 8547 (October 2026): https://csrc.nist.gov/pubs/ir/8547/final
  Executive Order 14412 (2026-06-22): https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks
  OMB M-26-15 (2026-06-24): https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf

Not quantum-safe, in the order to migrate (4 of 4 findings):
  Safety      Asset          Algorithm  Migrate first  Rule      Resource
  Vulnerable  root-ca        RSA-4096   critical (80)  QDAY1001  https://kv-example.vault.azure.net/certificates/root-ca
  Vulnerable  data-wrap-key  RSA-2048   high (70)      QDAY2001  https://kv-example.vault.azure.net/keys/data-wrap-key
  Vulnerable  web-frontend   EC-P-256   medium (50)    QDAY1001  https://kv-example.vault.azure.net/certificates/web-frontend
  Vulnerable  signing-key    EC-P-384   medium (50)    QDAY2001  https://kv-example.vault.azure.net/keys/signing-key
```

Useful options:

| Option | What it does |
| --- | --- |
| `--subscription <id>` | Scan a subscription. Can be given more than once. |
| `--management-group <id>` | Scan the subscriptions of a management group. |
| `--vault <uri>` | Scan one Key Vault. |
| `--probe-tls` | Also measure the TLS key exchange of the sites and Front Door endpoints found (see above). Off by default. |
| `--output cbom,sarif,md,html,csv` | Write report files: a CycloneDX CBOM, SARIF, Markdown, HTML or CSV. |
| `--out <directory>` | Where the report files go. |
| `--fail-on <priority>` | Exit with code 1 when a finding has this priority or a higher one. |

`dotnet run --project src/QDay.Cli -- scan --help` lists every option.

Exit codes: `0` the scan is complete, `1` a finding reached `--fail-on`, `2` the scan is
incomplete, `3` the scan could not run, `130` it was cancelled. A vault that the account is not
allowed to read makes a scan incomplete, and the output says which vault and why, so that an
empty list is never taken for a safe vault. An Application Gateway certificate or HTTPS listener that is
skipped, and a gateway query that fails or is truncated, make a scan incomplete too, and so does a host
that the TLS probe could not measure.

### Reports and dated milestones

The Markdown and HTML reports start with an executive summary for someone who does not read cryptography:
whether the scan is complete, how many assets were examined and how many are quantum-safe, the findings by
priority, how many assets each dated milestone applies to, how many assets are not quantum-safe and have no date,
and the sources of the dates with the day QDay's list was last updated. The CSV, SARIF and CycloneDX reports carry
the earliest milestone of each asset and the IDs of all of them. The console prints the same milestone lines.

The milestones are published ones. NIST IR 8547 (October 2026) deprecates RSA, elliptic-curve, EdDSA and Diffie-Hellman
algorithms after 2030 and disallows them after 2035, and disallows SHA-1 and the 112-bit hashes (SHA-224 and the other
224-bit hashes) after 2030. Executive Order 14412 (2026-06-22) and OMB M-26-15 (2026-06-24) set 2030-12-31 for post-quantum
key establishment and 2031-12-31 for post-quantum signatures on US federal high value assets and high-impact systems, not
national security systems. QDay does not know whether those systems include yours, and it makes no claim of compliance. A
milestone changes no verdict, finding, score, priority or exit code. [docs/scoring.md][scoring] has the rules, the table of
milestones with who each applies to, and what the IDs in the CSV, SARIF and CycloneDX reports mean.

## Use the library

```
dotnet add package QDay.Azure
```

The same scan from your own code. This is the sample in
[`samples/QDay.Samples.KeyVaultCertificates`][sample], without its argument check:

```csharp
using Azure.Identity;

using QDay.Azure;

var scanner = new AzureKeyVaultScanner(new DefaultAzureCredential());

await foreach (var vault in scanner.GetKeyVaultsAsync(subscriptionId))
{
    Console.WriteLine(vault.Name);

    var certificates = await scanner.GetCertificatesAsync(vault);
    foreach (var certificate in certificates.Certificates.Where(certificate => !certificate.IsQuantumSafe))
    {
        Console.WriteLine($"  certificate {certificate.Asset.Name}: {certificate.Safety}");
    }

    var keys = await scanner.GetKeysAsync(vault);
    foreach (var key in keys.Keys.Where(key => !key.IsQuantumSafe))
    {
        Console.WriteLine($"  key {key.Asset.Name}: {key.Safety}");
    }

    // A vault that could not be read completely says so, so that an empty list is not taken for a safe vault.
    if (!certificates.IsComplete || !keys.IsComplete)
    {
        Console.WriteLine("  not everything in this vault could be read");
    }
}
```

What you get back:

- `IsQuantumSafe` is the yes-or-no answer. It is true only when every algorithm of the
  certificate or key is safe.
- `Safety` is the reason: `Vulnerable`, `Unknown`, `Weakened`, `Transitional` or `Safe`. An
  algorithm QDay does not recognise is `Unknown`, and it is never called safe.
- `Asset.Milestones` are the dated milestones that apply to the certificate or key, earliest first (`Asset.EarliestMilestone`
  is the first). They are information for reporting and never change the verdict.
- `Findings`, `Score` and `Priority` say what to migrate first.
  [docs/scoring.md][scoring] explains how they are worked out. An item that is safe
  has no finding and no priority.

### A verdict on what the Key Vault SDK returns

If your code already reads certificates and keys with the Azure SDK, ask QDay about the object
you got. These extension methods are in the `QDay.Azure` namespace:

```csharp
using Azure.Identity;
using Azure.Security.KeyVault.Certificates;

using QDay.Azure;

var client = new CertificateClient(vaultUri, new DefaultAzureCredential());
var certificate = await client.GetCertificateAsync("my-certificate");

bool safe = certificate.Value.IsQuantumSafe();
ScannedCertificate verdict = certificate.Value.ToScannedCertificate();
```

`KeyVaultKey` has the same two methods, `IsQuantumSafe()` and `ToScannedKey()`. The SDK call is
your own: QDay only judges the object it gets and sends no request. The verdict is the same
one the scanner gives. A certificate without content throws an `ArgumentException`. To read a
whole vault, use `AzureKeyVaultScanner`.

### A whole scan, with a report

`AzureKeyVaultScanner` answers questions about one vault at a time. To scan subscriptions,
management groups or vaults in one run and write a report, use the scan engine. It is what the
`qday` command uses. The report writers are in the `QDay.Reporting` package.

```csharp
using Azure.Identity;

using QDay.Azure;
using QDay.Core.Scanning;
using QDay.Reporting;

var options = new AzureScanOptions { Credential = new DefaultAzureCredential() };
options.Targets.Add(AzureScanTarget.Subscription(subscriptionId));

var engine = new ScanEngine([new AzureScanProvider(options)]);
var result = await engine.RunAsync();

Console.WriteLine($"{result.Status}: {result.Findings.Count} findings in {result.Assets.Count} assets");

await using var file = File.Create("qday-report.sarif");
await ReportWriters.Find("sarif")!.WriteAsync(new ScanReport(result, "1.0"), file);
```

`ReportWriters.Find` takes `cbom`, `sarif`, `md`, `html` or `csv`. The result also says what
could not be read, and its status is `Complete` only when nothing was skipped.

To probe TLS endpoints too, set `ProbeTls = true` on the options (with dependency injection, in the `AddAzure` callback). It is
`false` by default and has the limits described above.

Also there when you need it:

- Dependency injection: `services.AddQDay().AddAzure()`. Each configuration callback has an
  overload that also receives the `IServiceProvider`.
- OpenTelemetry: the optional `QDay.OpenTelemetry` project adds `AddQDayInstrumentation()` for
  a tracer or meter provider. The other libraries do not depend on OpenTelemetry.

## The projects

| Project | What it is | NuGet |
| --- | --- | --- |
| `QDay.Core` | The model, the algorithm classification, the scoring and the scan engine. No cloud SDK. | [QDay.Core][nuget-core] |
| `QDay.Azure` | The Azure provider: Key Vault certificates and keys, Application Gateway listener certificates and the key exchange of HTTPS listeners, and the opt-in TLS key exchange probe. | [QDay.Azure][nuget-azure] |
| `QDay.Reporting` | The report writers: CycloneDX CBOM, SARIF, Markdown, HTML and CSV. | [QDay.Reporting][nuget-reporting] |
| `QDay.OpenTelemetry` | Optional: connects the telemetry of a scan to OpenTelemetry. | [QDay.OpenTelemetry][nuget-opentelemetry] |
| `QDay.Cli` | The `qday` command. | Not packaged yet |

## Contributing

See [CONTRIBUTING.md][contributing] for how to build, test and send a change. Agents that
work in this repository start with [AGENTS.md][agents].

## License

MIT License. See [LICENSE][license].

QDay is an independent open-source project. It is not affiliated with, endorsed by, or
sponsored by Microsoft Corporation or Amazon Web Services, Inc. Product names such as Azure and
AWS are trademarks of their respective owners and are used only to describe compatibility.

[badge-azure]: https://img.shields.io/nuget/v/QDay.Azure
[nuget-core]: https://www.nuget.org/packages/QDay.Core
[nuget-azure]: https://www.nuget.org/packages/QDay.Azure
[nuget-reporting]: https://www.nuget.org/packages/QDay.Reporting
[nuget-opentelemetry]: https://www.nuget.org/packages/QDay.OpenTelemetry
[releases]: https://github.com/McDonaldSean/QDay/releases
[sample]: https://github.com/McDonaldSean/QDay/blob/main/samples/README.md
[scoring]: https://github.com/McDonaldSean/QDay/blob/main/docs/scoring.md
[contributing]: https://github.com/McDonaldSean/QDay/blob/main/CONTRIBUTING.md
[agents]: https://github.com/McDonaldSean/QDay/blob/main/AGENTS.md
[license]: https://github.com/McDonaldSean/QDay/blob/main/LICENSE

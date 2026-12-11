# Samples

Small programs that show how to use the QDay libraries from your own code. They only read.

## QDay.Samples.KeyVaultCertificates

Walks the Key Vaults of an Azure subscription, reads every certificate in them and prints, for
each vault, how many certificates it read and how many are not quantum-safe. Those it lists with
the verdict, the algorithm that a quantum computer breaks, and which to migrate first. It is about
post-quantum readiness only: it does not report certificates that are about to expire. It never
changes a vault, and it never reads a secret or a private key: only the public part of each
certificate.

### Run it

Sign in first, for example with `az login`. Then, from the repository root:

```
dotnet run --project samples/QDay.Samples.KeyVaultCertificates -- [subscription-id]
```

The subscription is the first argument, else the environment variable `AZURE_SUBSCRIPTION_ID`,
else every subscription the signed-in account can see.

### What the account needs

- The `Reader` role on the subscription, to find the vaults.
- For each vault, permission to read certificates: the `Key Vault Reader` role when the vault
  uses Azure role-based access control, or an access policy with the certificate permissions
  Get and List.

A vault that the account may not read is not an error. It is listed with the reason.

### The code

```csharp
var scanner = new AzureKeyVaultScanner(new DefaultAzureCredential());

await foreach (var vault in scanner.GetKeyVaultsAsync(subscriptionId))
{
    var scan = await scanner.GetCertificatesAsync(vault);

    // scan.Certificates: every certificate that was read, highest score first. Each one
    //                    says certificate.IsQuantumSafe and certificate.Safety.
    // scan.Skipped:      what could not be read, with a reason and an error code.
    // scan.IsComplete:   false when anything was skipped, so an empty list is not
    //                    mistaken for an empty vault.
    foreach (var certificate in scan.Certificates.Where(c => !c.IsQuantumSafe))
    {
        Console.WriteLine($"{certificate.Safety} {certificate.Asset.Name} {certificate.Priority} ({certificate.Score})");
    }
}
```

If you already have a vault URI, from the Azure SDK, from configuration or from infrastructure
code, skip the listing:

```csharp
var scan = await scanner.GetCertificatesAsync(new Uri("https://<vault-name>.vault.azure.net"));
```

`IsQuantumSafe` and `Safety` answer whether a certificate is safe. The priority and the score say
which certificate to migrate first, not whether one is safe: see `docs/scoring.md`.
`GetVulnerableCertificatesAsync` is the shortcut for only the certificates that have a finding.

QDay builds its own clients, so that every request goes through its read-only guard. It does not
accept a client from the caller.

### Example output

The names below are made up.

```
Subscription 00000000-0000-0000-0000-000000000000

  kv-example-main (westus)
    6 certificates read, 5 not quantum-safe
    Safety      Certificate    Algorithm  Migrate first
    Vulnerable  root-ca        RSA-4096   Critical (80)
    Vulnerable  api-gateway    RSA-2048   High (65)
    Vulnerable  web-frontend   EC-P-256   Medium (50)
    Unknown     legacy-device  1.2.3.4.5  Medium (45)
    Vulnerable  old-service    RSA-2048   Low (20)

  kv-example-locked (westus)
    not read: Forbidden (ForbiddenByRbac)
    0 certificates read, 0 not quantum-safe

  kv-example-partly (westus)
    certificate broken-import not read: Error (UnreadableResponse)
    3 certificates read, 2 not quantum-safe
    Safety      Certificate  Algorithm  Migrate first
    Vulnerable  billing-api  RSA-2048   High (65)
    Vulnerable  report-tool  EC-P-256   Medium (50)

Subscription 11111111-1111-1111-1111-111111111111
  no Key Vaults visible: check the subscription ID and your access

3 vaults seen, 1 read completely, 1 read partly, 1 not read.
9 certificates read, 7 not quantum-safe.
```

A certificate that is quantum-safe is read and counted but not listed: there is no row for it. The
columns are the verdict (`Safety`), the certificate name, the algorithm that raised the first
finding (it is not always the algorithm of the public key; for a certificate without a finding it
is the first algorithm as unsafe as the verdict), and the priority with the score (0 to 100) that
say which to migrate first. The sample prints no expiry date: watching for certificates that are
about to expire is the job of other tools. The score does take the validity period into account,
because a certificate that stays valid for many years is exposed for longer: `docs/scoring.md`
explains it.

A line that says `not read` is about the vault when it names no certificate, and about one
certificate when it starts with `certificate <name>` (or `a certificate`, when the name was not
usable). The closing summary tells three cases apart: a vault that was read completely, a vault
that was read partly (something was skipped, but at least one certificate was read), and a vault
that was not read at all.

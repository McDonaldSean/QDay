# Samples

Small programs that show how to use the QDay libraries from your own code. They only read.

## QDay.Samples.KeyVaultCertificates

Walks the Key Vaults of an Azure subscription and prints the certificates in them that use
quantum-vulnerable algorithms, highest score first. It never changes a vault, and it never reads
a secret or a private key: only the public part of each certificate.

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
    var scan = await scanner.GetVulnerableCertificatesAsync(vault);

    // scan.Certificates: the certificates of concern, highest score first.
    // scan.Skipped:      what could not be read, with a reason and an error code.
    // scan.IsComplete:   false when anything was skipped, so an empty list is not
    //                    mistaken for a clean vault.
}
```

If you already have a vault URI, from the Azure SDK, from configuration or from infrastructure
code, skip the listing:

```csharp
var scan = await scanner.GetVulnerableCertificatesAsync(new Uri("https://<vault-name>.vault.azure.net"));
```

QDay builds its own clients, so that every request goes through its read-only guard. It does not
accept a client from the caller.

### Example output

The names below are made up.

```
Subscription 00000000-0000-0000-0000-000000000000

  kv-example-main (westus)
    4 certificates read, 4 of concern
    Critical  80  root-ca       RSA-4096  expires 2041-12-09  QDAY1001
    High      65  api-gateway   RSA-2048  expires 2036-12-09  QDAY1001
    Medium    50  web-frontend  EC-P-256  expires 2027-12-09  QDAY1001
    Low       20  old-service   RSA-2048  expired 2026-12-10  QDAY1001

  kv-example-locked (westus)
    not read: Forbidden (ForbiddenByRbac)
    0 certificates read, 0 of concern

2 vaults seen, 1 read completely, 1 not read.
4 certificates read, 4 of concern.
```

The columns are the priority, the score (0 to 100), the certificate name, the algorithm of its
public key, when it expires and the rule that raised the finding. `docs/scoring.md` explains the
score.

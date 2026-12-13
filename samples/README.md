# Samples

Small programs that show how to use the QDay libraries from your own code. They only read.

The second sample is the scan job in [`deploy/`](../deploy/README.md): a whole scan with the scan engine, the report writers and
OpenTelemetry, run once as a generic host that writes the reports to blob storage.

## QDay.Samples.KeyVaultCertificates

Goes through the Key Vaults of an Azure subscription and lists the certificates and keys that are
not quantum-safe. It never changes a vault, and it never reads a secret or a private key.

### Run it

Sign in first, for example with `az login`. Then, from the repository root:

```
dotnet run --project samples/QDay.Samples.KeyVaultCertificates -- <subscription-id>
```

The account needs the `Reader` role on the subscription, to find the vaults, and permission to read
certificates and keys in each vault: the `Key Vault Reader` role, or an access policy with Get and
List for certificates and for keys.

### The code

This is the whole program, without the argument check:

```csharp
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

    if (!certificates.IsComplete || !keys.IsComplete)
    {
        Console.WriteLine("  not everything in this vault could be read");
    }
}
```

If you already have a vault URI, skip the listing and pass the URI:
`scanner.GetCertificatesAsync(new Uri("https://<vault-name>.vault.azure.net"))`.

### Example output

The names below are made up.

```
kv-example-main
  certificate api-gateway: Vulnerable
  certificate web-frontend: Vulnerable
  key data-wrap-key: Vulnerable
kv-example-locked
  not everything in this vault could be read
```

### More than the sample shows

- `IsComplete` is false when a vault, a certificate or a key could not be read. `Skipped` says which
  and why. A vault the account may not read is not an error.
- Each certificate and key also has `Findings`, a `Priority` and a `Score` that say which to migrate
  first: see `docs/scoring.md`.
- A key that backs a certificate is not listed as a key: the certificate carries it.
- QDay builds its own clients, so that every request goes through its read-only guard.

# QDay Azure sandbox

A small, disposable set of Azure resources for checking the QDay scanner against real Azure
responses instead of only fixtures. Create it, run the validation, then delete it.

The scripts need PowerShell 7.4 or newer and the Azure CLI. They use the credentials of
`az login` and the subscription chosen with `az account set`. They never print tokens, passwords,
private keys, or subscription and tenant IDs.

| Script | What it does |
| --- | --- |
| `New-QDaySandbox.ps1` | Creates the sandbox. The only script that creates anything in Azure. |
| `Save-QDaySandboxResponses.ps1` | Records raw responses from the sandbox. Read-only. |
| `ConvertTo-QDayFixtures.ps1` | Turns raw recordings into sanitized fixtures. No Azure or network calls. |
| `Remove-QDaySandbox.ps1` | Deletes the sandbox. |

## What it creates

Everything carries the tags `purpose=qday-sandbox` and `createdBy=qday-sandbox-script`.

| Resource | Name | Purpose |
| --- | --- | --- |
| Resource group | `qday-sandbox` (default) | Holds the vaults. Also tagged `suffix=<suffix>`. |
| Key Vault `main` | `kvqday<suffix>m` | Azure RBAC. The signed-in user gets "Key Vault Certificates Officer" on this vault only. Holds the test certificates. Not created when `-MainVaultName` is used. |
| Key Vault `rbac` | `kvqday<suffix>r` | Azure RBAC, with no data-plane role for the signed-in user. A certificate list call is expected to fail with 403. |
| Key Vault `policy` | `kvqday<suffix>p` | Vault access policy model, created with no access policy for the signed-in user. A certificate list call is expected to fail with 403. |
| Key Vault `firewall` | `kvqday<suffix>f` | Azure RBAC, firewall default action Deny, no bypass, no IP rules. Data-plane calls are refused by the firewall. |
| Key Vault `private` | `kvqday<suffix>n` | Azure RBAC, public network access disabled, no private endpoint. The signed-in user gets "Key Vault Reader" on this vault only, so that the network setting, and not a missing role, is what refuses the call. |

Nothing else is created. All vaults use the standard SKU, soft-delete retention of 7 days and no
purge protection (purge protection cannot be switched off again and would block cleanup).

The `main` vault receives these certificates (self-signed or issued by the sandbox root, names
under `.qday-sandbox.example`, which is a reserved name):

`rsa2048-leaf`, `rsa3072-leaf`, `rsa4096-leaf`, `ec-p256-leaf`, `ec-p384-leaf`, `ec-p521-leaf`,
`rsa2048-long` (10 years), `rsa4096-root-ca` (CA, 15 years), `ec-p384-issued` (issued by the root),
`rsa2048-expired`, `rsa2048-disabled` and `rsa2048-rotated` (two versions).

Key Vault refuses to import a certificate that has already expired, so `rsa2048-expired` is
imported with 15 minutes of validity left. It is an expired certificate from 15 minutes after the
run, so wait that long before validating how expired certificates are reported.

### Test keys

The `main` vault also receives seven standalone keys. The QDay keys analyzer reads Key Vault keys
(`GET /keys` and `GET /keys/{name}`) and skips the keys that back a certificate (they are listed
with `"managed": true`). Every key in the vault so far backs one of the test certificates, so these
give the analyzer, and the recordings, something to look at.

| Key | Type | Operations |
| --- | --- | --- |
| `key-rsa2048-wrap` | RSA 2048 | `wrapKey`, `unwrapKey` |
| `key-rsa3072-sign` | RSA 3072 | `sign`, `verify` |
| `key-rsa4096-all` | RSA 4096 | all six (the default) |
| `key-ec-p256-sign` | EC P-256 | `sign`, `verify` |
| `key-ec-p521-sign` | EC P-521 | `sign`, `verify` |
| `key-ec-p256k-sign` | EC P-256K | `sign`, `verify` |
| `key-rsa2048-disabled` | RSA 2048 | `wrapKey`, `unwrapKey`, created disabled |

They carry the same two sandbox tags. They are created with `az keyvault key create` and
`--protection software`. HSM-protected keys and key rotation policies are never created, because
both cost money. A key that already exists is never created again, also with `-Force`, because that
would add a version. A vault the script creates also gives the signed-in user "Key Vault Crypto
Officer". For an existing vault (`-MainVaultName`) nothing is granted: the script checks that keys
can be listed, reports a refused create as `failed` with the advice to give the identity "Key Vault
Crypto Officer", and goes on.

### Using a vault you already have

```powershell
./eng/sandbox/New-QDaySandbox.ps1 -MainVaultName <your-vault>
```

The test certificates and keys are then added to that vault and no `main` vault is created. The
scripts do not create, tag, reconfigure or delete your vault and grant no roles on it, so you
must already be able to import certificates there, and to create keys (for example with Key Vault
Crypto Officer). Every imported certificate and created key carries the two sandbox tags, and the
remove script deletes exactly those and nothing else. A certificate or key that already exists
under one of the test names without the sandbox tag is skipped, also with `-Force`.

## Cost

Standard-SKU Key Vaults have no hourly or monthly charge. They are billed per operation (and
certificate operations are priced higher than plain secret operations), so a few dozen imports and
a handful of validation runs should cost far less than a cent per run. Check the current Key Vault
pricing page if in doubt. The resource group, role assignments and tags are free.

Software-protected keys have no monthly fee either. Their operations cost $0.03 per 10,000 for RSA
2048 and $0.15 per 10,000 for the other key types (as on the public price list when this was
written). HSM-protected keys cost a monthly fee per key, and an automated key rotation costs $1
each. That is why the scripts create software keys only, never with `-HSM`, and never set a
rotation policy.

Even so, remove the sandbox when validation is finished.

## Permissions the signed-in user needs

- Create resource groups and Key Vaults in the subscription (for example Contributor on the
  subscription, and the `Microsoft.KeyVault` resource provider registered).
- Create a role assignment on the `private` vault and, without `-MainVaultName`, on the `main`
  vault (for example Owner or User Access Administrator on the resource group or subscription).
- Permission to read and purge soft-deleted vaults for the cleanup script
  (`Microsoft.KeyVault/locations/deletedVaults/purge/action`).
- With `-MainVaultName`: permission to import, delete and purge certificates in that vault (for
  example Key Vault Certificates Officer), and to create, delete and purge keys (for example Key
  Vault Crypto Officer). Without the key permission the test keys are reported as `failed` or left
  in place, and the scripts go on.

The `rbac` and `policy` vaults only refuse access when the signed-in user has no data-plane role
inherited from a higher scope. The script reports `allowed-unexpectedly` when a vault that should
refuse access can be read.

What the four refusing vaults answer, as recorded from this sandbox:

| Vault | Status | `error.innererror.code` |
| --- | --- | --- |
| `rbac` | 403 | `ForbiddenByRbac` |
| `policy` | 403 | `AccessDenied` |
| `firewall` | 403 | `ForbiddenByFirewall`, whether or not the caller has a role |
| `private` | 403 | `ForbiddenByConnection` once the caller has a role. Without a role it answers `ForbiddenByRbac`: the missing role is reported first and hides the network setting. |

The signed-in identity can be a user or a service principal.

## Run it

```powershell
az login
az account set --subscription "<name or id>"

./eng/sandbox/New-QDaySandbox.ps1 -WhatIf   # shows what would happen, nothing is written to Azure
./eng/sandbox/New-QDaySandbox.ps1           # creates the sandbox
```

Parameters: `-ResourceGroupName`, `-MainVaultName` (see above), `-Location` (default `eastus`),
`-Suffix` (6 to 8 lower-case letters or digits; when omitted the `suffix` tag of an existing group
is reused, otherwise a random one is generated), `-Force` (import certificates again that already
exist, which adds versions; keys are never created again). Running it again is safe: existing
vaults, certificates and keys are reused or skipped.

After the role assignments on the `main` vault the script polls until a certificate list call and a
key list call succeed (up to five minutes), because role assignments take time to propagate. It then probes the
`rbac`, `policy`, `firewall` and `private` vaults, where a 403 is the expected, successful outcome.
For the `private` vault it keeps probing (up to ten minutes) while the refusal still names the
missing role, until the role assignment there has taken effect.

The script writes the vault names, URIs and per-certificate outcomes to
`eng/sandbox/.sandbox.local.json`. The per-key outcomes are in its `keys` array.

### Generating certificates without Azure

```powershell
./eng/sandbox/New-QDaySandbox.ps1 -GenerateOnly -OutputDirectory ./some-folder
```

This makes no Azure calls. It writes every test certificate as a PFX plus a `manifest.json` with the
expected properties and the throwaway PFX passwords. Delete the folder afterwards.

## Record responses and rebuild the fixtures

The automated tests replay the files under `tests/fixtures/azure`. They were made from this
sandbox in two steps:

```powershell
./eng/sandbox/Save-QDaySandboxResponses.ps1 -OutputDirectory ./recordings/<date>
./eng/sandbox/ConvertTo-QDayFixtures.ps1 -RecordingDirectory ./recordings/<date>
```

`Save-QDaySandboxResponses.ps1` sends the kinds of request the scanner sends (subscriptions and
tenants, Resource Graph queries by subscription and by management group, the certificate
endpoints of all five vaults, including the four that refuse access, and the key endpoints
`GET /keys` and `GET /keys/{name}`) and saves every response as one JSON file. The key exchanges
are recorded last, so the numbers in the file names of the other exchanges stay as they were. For
the `main` vault they are the list without a token, the list, the list in pages of three, every
key that is not `managed`, one `managed` key (`rsa2048-leaf`), a key that does not exist and an
unknown API version; for each vault that refuses access, the list without and with a token.
Every request is a GET,
except the Resource Graph query, which is a POST that only reads. It never calls a `/secrets`
endpoint, never writes to `/keys` and never writes a request header to disk. It refuses to write anywhere but below
a folder named `recordings`, because its output is raw: it holds real subscription, tenant and
object IDs, vault names and the caller's IP address.

`ConvertTo-QDayFixtures.ps1` replaces all of that with fixed fake values (see
`tests/fixtures/azure/README.md`), keeps only a short allowlist of response headers and writes
the fixtures. Before it writes anything it searches its own output for leftovers, and writes
nothing when it finds one. Review the diff of `tests/fixtures/azure` before committing it all the
same.

In the key fixtures the recorded key material is replaced too, although it is only the public part
of throwaway keys: `n` of an RSA key by the modulus of a key of the same size, and `x` and `y` of
an EC key by the point of a key of the same curve, all generated on your machine during the
conversion. Where the platform cannot create a curve, random bytes of the same
length are used and a warning is printed. The generated values differ from run to run, so
converting the same recording twice changes those values (and only those). Everything else in the
fixtures is the same from run to run.

Record again after changing what the sandbox holds or which requests the scanner sends.

## Remove it

```powershell
./eng/sandbox/Remove-QDaySandbox.ps1 -WhatIf
./eng/sandbox/Remove-QDaySandbox.ps1
```

The script refuses to delete a resource group that does not carry `purpose=qday-sandbox`. It
deletes the resource group, waits, purges the soft-deleted `kvqday*` vaults that came from it
(only those whose tags mark them as sandbox vaults), and deletes `.sandbox.local.json`.

When the sandbox used `-MainVaultName`, the remove script reads that vault's name from
`.sandbox.local.json` (or from its own `-MainVaultName` parameter), deletes and purges the
certificates there that carry both sandbox tags, then the keys that carry both sandbox tags and
are not `managed`, and leaves the vault itself alone. This includes keys left soft-deleted by an
earlier run. A key that backs a certificate goes away with its certificate and is never deleted
on its own. If the keys cannot be listed (no key role), the script warns and goes on. In a vault
the scripts created, the keys go away with the vault.

`-KeepSoftDeleted` skips all purges; the names then stay reserved until the retention ends.

## Do not commit

Never commit `eng/sandbox/.sandbox.local.json`, generated PFX files or `manifest.json`, or anything
recorded from a real subscription (raw responses go into a `recordings/` folder, which is
git-ignored at any depth). Recorded responses contain real subscription IDs, tenant IDs and vault
names. Only the output of `ConvertTo-QDayFixtures.ps1` goes under `tests/fixtures`. Delete the raw
recordings when you no longer need them.

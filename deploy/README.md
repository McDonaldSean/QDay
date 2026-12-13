# Deploy

`QDay.ScanJob` runs one QDay scan, writes the reports to blob storage and exits. It is the
second sample after [`samples/`](../samples/README.md): the whole program is
[`Program.cs`](QDay.ScanJob/Program.cs), a generic host that wires up the libraries. It is not a NuGet package and
not Native AOT.

## What it does

1. Reads its settings (below) and signs in with the credential that its environment calls for (see "How it signs in").
2. Creates the blob container if it is missing.
3. Scans with `services.AddQDay().AddAzure(...)`, the same engine and the same read-only guard as `qday scan`.
4. Writes each report to its own blob, `<start of the scan, UTC>/qday-report.<ext>`, for example
   `2026-01-31T060000Z/qday-report.sarif`, with a content type. A blob is only created, never replaced.
5. Logs a summary: the status, the number of assets, the findings by priority and the URI of each report.

**The scan only reads customer resources.** The one thing the job writes besides the reports is the container of
its own storage account, which needs the `Storage Blob Data Contributor` role on that account.

## How it signs in

The environment of the host decides. There is no setting for it.

- In the `Development` environment (`DOTNET_ENVIRONMENT=Development`): `DefaultAzureCredential`, so that your
  `az login` or your IDE sign-in works on your machine.
- In any other environment: workload identity (`WorkloadIdentityCredential`) when `AZURE_FEDERATED_TOKEN_FILE`,
  `AZURE_CLIENT_ID` and `AZURE_TENANT_ID` are all set, otherwise `ManagedIdentityCredential`: the user-assigned identity
  with the client ID of `ManagedIdentityClientId` or `AZURE_CLIENT_ID`, or the system-assigned identity without one.
  The full chain is never used outside Development.

The `qday` command defaults to the Azure CLI login for the same reason: the full chain can pick an identity that nobody
chose. The scan job uses the chain only in Development, on a developer's machine, and an identity that its platform names
everywhere else.

## Settings

The job reads the `QDay:ScanJob` section of its configuration. As environment variables the keys are written with
a double underscore, for example `QDay__ScanJob__Subscriptions`. A list is one comma separated value or several
indexed values (`QDay__ScanJob__Subscriptions__0`).

| Setting | Meaning | Default |
| --- | --- | --- |
| `Subscriptions` | Subscription IDs (GUIDs) to scan. | all |
| `ManagementGroups` | Management groups whose subscriptions are scanned. | none |
| `ManagedIdentityClientId` | Client ID of a user-assigned managed identity, used only when the job signs in with a managed identity. `AZURE_CLIENT_ID` is read when this is not set. | the system-assigned identity |
| `Reports` | Formats: `cbom`, `sarif`, `md`, `html`, `csv`. | all five |
| `ContainerName` | Blob container for the reports. | `reports` |
| `Cloud` | `public`, `usgov` or `china`. | `public` |

With no subscription and no management group the job scans every subscription the identity can see, as `qday scan`
does. The word `all` says so on purpose. A value that is not valid ends the job with exit code 3 before anything is
sent, and the log says which setting it was.

The storage comes from the connection `ConnectionStrings__blobs`. A blob service URI such as
`https://<account>.blob.core.windows.net/` is used with the same credential as the scan. Anything else is taken as a
connection string, for the Azurite emulator `UseDevelopmentStorage=true`.

Traces, metrics and logs are sent over OTLP when `OTEL_EXPORTER_OTLP_ENDPOINT` is set (the standard OpenTelemetry
variables apply). Without it nothing is exported and the logs go to the console.

## Run it by hand

Sign in with `az login`, then, with made-up values:

```
$env:DOTNET_ENVIRONMENT = "Development"
$env:QDay__ScanJob__Subscriptions = "00000000-0000-0000-0000-000000000000"
$env:ConnectionStrings__blobs = "https://<account>.blob.core.windows.net/"
dotnet run --project deploy/QDay.ScanJob
```

In a POSIX shell use `export QDay__ScanJob__Subscriptions=...`. Your account needs the permissions of
`dotnet run --project src/QDay.Cli -- permissions` on what it scans and `Storage Blob Data Contributor` on the
storage account.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The scan is complete and the reports are written. |
| `2` | The scan is incomplete: something could not be read. The reports are written and say what. |
| `3` | The job could not run: an invalid setting, a sign-in that failed, or storage that could not be written. |
| `130` | The job was cancelled. |

Exit code `1` of `qday scan` belongs to `--fail-on`, which the job does not have.

## In Azure

The identity of the job needs `Reader` on what it scans, and the Key Vault read permissions that
`qday permissions` lists (`Key Vault Reader`, or access policies for a vault that has not moved to Azure RBAC). Assign
them yourself: an app model that creates the job's resources cannot grant roles on a subscription it does not own.

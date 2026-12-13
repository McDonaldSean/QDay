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

- In the `Development` environment (`IsDevelopment()`, which `DOTNET_ENVIRONMENT=Development` sets): `DefaultAzureCredential`, so
  that your `az login` or your IDE sign-in works on your machine.
- In any other environment: `ManagedIdentityCredential`, the managed identity of the Azure resource the job runs in: the
  user-assigned identity with the client ID of `ManagedIdentityClientId` or the resource ID of `ManagedIdentityResourceId`
  (`AZURE_CLIENT_ID` only when neither is set), or the system-assigned identity without one. The full chain is never used
  outside Development.

The `qday` command defaults to the Azure CLI login for the same reason: the full chain can pick an identity that nobody
chose. The scan job uses the chain only in Development, on a developer's machine, and its managed identity everywhere
else.

## Settings

The job reads the `QDay:ScanJob` section of its configuration. As environment variables the keys are written with
a double underscore, for example `QDay__ScanJob__Subscriptions`. A list is one comma separated value or several
indexed values (`QDay__ScanJob__Subscriptions__0`).

| Setting | Meaning | Default |
| --- | --- | --- |
| `Subscriptions` | Subscription IDs (GUIDs) to scan. | all |
| `ManagementGroups` | Management groups whose subscriptions are scanned. | none |
| `ManagedIdentityClientId` | Client ID of a user-assigned managed identity, used only when the job signs in with a managed identity. Set this or `ManagedIdentityResourceId`, not both. `AZURE_CLIENT_ID` is read when neither is set. | the system-assigned identity |
| `ManagedIdentityResourceId` | Resource ID of a user-assigned managed identity, for example `/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/example-rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/example-identity`. Used only when the job signs in with a managed identity. | the system-assigned identity |
| `Reports` | Formats: `cbom`, `sarif`, `md`, `html`, `csv`. | all five |
| `ContainerName` | Blob container for the reports. | `reports` |
| `Cloud` | The Azure cloud, by the name of `ArmEnvironment` in the Azure SDK, in any case: `AzurePublicCloud`, `AzureGovernment` or `AzureChina`. | `AzurePublicCloud` |

With no subscription and no management group the job scans every subscription the identity can see, as `qday scan`
does. The value `all` asks for the same.

The storage is required. It comes from the connection `ConnectionStrings__blobs`, which Aspire sets, and Aspire's Azure Blob
Storage client integration (`Aspire.Azure.Storage.Blobs`) reads it. A blob service URI such as
`https://<account>.blob.core.windows.net/` is used with the same credential as the scan. A connection string is used
as it is, for the Azurite emulator `UseDevelopmentStorage=true`. The job checks that it is set when it starts, and a
connection string that is not valid ends the job with exit code 3.

The job checks every setting when it starts, with the options pattern and validation at start. If any is missing or not
valid, the host logs one error, "Hosting failed to start", that lists every problem by setting and never repeats a
value, and the job ends with exit code 3 before anything is sent.

Traces, metrics and logs are sent over OTLP when `OTEL_EXPORTER_OTLP_ENDPOINT` is set (the standard OpenTelemetry
variables apply). Without it nothing is exported and the logs go to the console.

## Run it with Aspire

`QDay.AppHost` is the Aspire app model of the job. Locally it runs the job once as `Development`, with the
[Azurite](https://learn.microsoft.com/azure/storage/common/storage-use-azurite) storage emulator for the reports and
the Aspire dashboard for its traces, metrics and logs.

You need the .NET 10 SDK, Docker running (Azurite is a container) and `az login`. Then give it the subscription to
scan. Nothing in the repository holds it: put it in the user secrets of the app host, which live in your profile,
or leave it out and the dashboard asks for it.

```
dotnet user-secrets set "Parameters:subscription-id" <subscription-id> --project deploy/QDay.AppHost
dotnet run --project deploy/QDay.AppHost
```

The value is one ID, several separated by commas, or `all`. `Parameters:management-group-id` is optional.
`aspire run` from the [Aspire CLI](https://aspire.dev) does the same as `dotnet run`.

Open the dashboard link that is printed. The `scan-job` resource ends as `Finished` with the job's exit code. Its
console and structured logs, the `qday.scan` trace and the `QDay` meter's metrics (`qday.assets`, `qday.findings`,
`qday.resources.skipped`, `qday.requests.forbidden` and `qday.requests.throttled`) are on the dashboard's pages. From
a terminal, `aspire describe`, `aspire logs scan-job` and `aspire otel traces scan-job` show the same resources, logs
and traces; metrics are only on the dashboard.

The reports are in the `reports` container of the emulator, one folder per run, until the app host stops: the
emulator keeps no data. Open them with [Azure Storage Explorer](https://learn.microsoft.com/azure/storage/storage-explorer/vs-azure-storage-explorer)
or another client of Azurite, on the blob port that the dashboard shows for `storage`.

The app host starts Azurite with `--skipApiVersionCheck`: the blob client asks for a newer API version than the
emulator knows, and Azurite would refuse every request.

## The Azure model

`aspire publish` turns the same app model into Bicep: an Azure Container Apps environment, a storage account, and the
job as a scheduled Container Apps job that runs every day at 06:00 UTC, as `Production`, with a managed identity that
gets data access to the storage account. Deploying it is not part of this repository yet; it will come from the
workflows, which build the container image. The identity still needs the scan permissions in "In Azure" below.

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
| `3` | The job could not run: a missing or invalid setting, a sign-in that failed, or storage that could not be written. |
| `130` | The job was cancelled. |

Exit code `1` of `qday scan` belongs to `--fail-on`, which the job does not have.

## In Azure

The identity of the job needs `Reader` on what it scans, and the Key Vault read permissions that
`qday permissions` lists (`Key Vault Reader`, or access policies for a vault that has not moved to Azure RBAC). Assign
them yourself: an app model that creates the job's resources cannot grant roles on a subscription it does not own.

// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

// The app model of the QDay scan job. Run it with "dotnet run --project deploy/QDay.AppHost" (see deploy/README.md).
//   Run mode:     the job runs once on this machine as Development (DefaultAzureCredential, so your az login), and writes its reports to the Azurite emulator.
//   Publish mode: the job is a scheduled Azure Container Apps job as Production (managed identity) with a storage account. A workflow deploys it, never a developer machine.

var builder = DistributedApplication.CreateBuilder(args);

// Nothing here is checked in: the values come from user secrets, or the dashboard asks for them.
var subscriptions = builder.AddParameter("subscription-id")
    .WithDescription("The subscription to scan: one ID, several IDs separated by commas, or `all` for every subscription the identity can see.", enableMarkdown: true);
var managementGroup = builder.AddParameter("management-group-id")
    .WithDescription("Optional. A management group whose subscriptions are scanned as well.")
    .AsOptional();

builder.AddAzureContainerAppEnvironment("qday-env");

var storage = builder.AddAzureStorage("storage");
if (builder.ExecutionContext.IsRunMode)
{
    // Azurite does not know the newest API version of the blob client and answers 400, which also keeps the storage unhealthy.
    // WithApiVersionCheck(false) did not reach the container in Aspire 17.0.1, so Azurite's own switch is passed.
    storage.RunAsEmulator(emulator => emulator.WithArgs("--skipApiVersionCheck"));
}

var blobs = storage.AddBlobs("blobs");

builder.AddDotnetProject("scan-job", "../QDay.ScanJob/QDay.ScanJob.csproj")
    .WithEnvironment("DOTNET_ENVIRONMENT", builder.ExecutionContext.IsRunMode ? "Development" : "Production")
    .WithEnvironment("QDay__ScanJob__Subscriptions", subscriptions)
    .WithEnvironment("QDay__ScanJob__ManagementGroups", managementGroup)
    .WithReference(blobs)
    .WaitFor(blobs)
    .PublishAsScheduledAzureContainerAppJob("0 6 * * *");

builder.Build().Run();

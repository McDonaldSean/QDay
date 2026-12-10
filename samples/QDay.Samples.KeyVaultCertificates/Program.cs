// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

// Lists the Key Vaults of an Azure subscription and shows the certificates in them that a quantum computer
// could break, highest score first. It only reads: it never changes a vault, and it never reads a secret or a key.
//
// Run it from the repository root, after signing in (for example with "az login"):
//
//   dotnet run --project samples/QDay.Samples.KeyVaultCertificates -- [subscription-id]
//
// The subscription is the first argument, else the environment variable AZURE_SUBSCRIPTION_ID, else every
// subscription the signed-in account can see. The account needs the Reader role on the subscription and a role
// that can read certificates in each vault (for example Key Vault Reader).

using System.Globalization;

using Azure;
using Azure.Identity;
using Azure.ResourceManager;

using QDay.Azure;

if (args is ["--help" or "-h", ..])
{
    Console.WriteLine("Usage: QDay.Samples.KeyVaultCertificates [subscription-id]");
    Console.WriteLine();
    Console.WriteLine("Lists the Key Vaults of a subscription and the certificates in them that use quantum-vulnerable algorithms.");
    Console.WriteLine("The subscription is the first argument, else AZURE_SUBSCRIPTION_ID, else every subscription you can see.");
    Console.WriteLine("Sign in first, for example with 'az login'. The sample only reads.");
    return 0;
}

using var cancellation = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    cancellation.Cancel();
};
var cancellationToken = cancellation.Token;

var credential = new DefaultAzureCredential();
var scanner = new AzureKeyVaultScanner(credential);

var vaultsSeen = 0;
var vaultsComplete = 0;
var certificatesRead = 0;
var certificatesOfConcern = 0;

try
{
    var subscriptionIds = new List<string>();
    var requested = args.Length > 0 ? args[0] : Environment.GetEnvironmentVariable("AZURE_SUBSCRIPTION_ID");
    if (!string.IsNullOrWhiteSpace(requested))
    {
        subscriptionIds.Add(requested);
    }
    else
    {
        // This listing is the sample's own request, made with the Azure SDK. It is not a QDay request.
        await foreach (var subscription in new ArmClient(credential).GetSubscriptions().GetAllAsync(cancellationToken))
        {
            subscriptionIds.Add(subscription.Data.SubscriptionId);
        }
    }

    foreach (var subscriptionId in subscriptionIds)
    {
        Console.WriteLine();
        Console.WriteLine(Text($"Subscription {subscriptionId}"));

        // A program that already has a vault URI (from the Azure SDK, configuration or infrastructure code) needs no listing:
        // it calls scanner.GetVulnerableCertificatesAsync(new Uri("https://<vault-name>.vault.azure.net")).
        await foreach (var vault in scanner.GetKeyVaultsAsync(subscriptionId, cancellationToken))
        {
            var scan = await scanner.GetVulnerableCertificatesAsync(vault, cancellationToken: cancellationToken);

            vaultsSeen++;
            vaultsComplete += scan.IsComplete ? 1 : 0;
            certificatesRead += scan.CertificatesExamined;
            certificatesOfConcern += scan.Certificates.Count;

            Console.WriteLine();
            Console.WriteLine(Text($"  {vault.Name} ({vault.Location})"));

            foreach (var skipped in scan.Skipped)
            {
                Console.WriteLine(Text($"    not read: {skipped.Reason} ({skipped.ErrorCode})"));
            }

            Console.WriteLine(Text($"    {scan.CertificatesExamined} certificates read, {scan.Certificates.Count} of concern"));

            var rows = scan.Certificates.Select(certificate =>
            {
                var finding = certificate.Findings[0];
                var expires = certificate.Asset.Certificate!.NotAfter;
                var verb = expires < DateTimeOffset.UtcNow ? "expired" : "expires";
                return new[]
                {
                    certificate.Priority.ToString(),
                    certificate.Score.ToString(CultureInfo.InvariantCulture),
                    certificate.Asset.Name,
                    finding.Algorithm.Algorithm.Name,
                    verb + " " + expires.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
                    finding.RuleId,
                };
            }).ToList();

            var widths = Enumerable.Range(0, 6).Select(column => rows.Select(row => row[column].Length).DefaultIfEmpty(0).Max()).ToArray();
            foreach (var row in rows)
            {
                Console.WriteLine("    " + string.Join("  ", row.Select((cell, column) => cell.PadRight(widths[column]))).TrimEnd());
            }
        }
    }

    Console.WriteLine();
    Console.WriteLine(Text($"{vaultsSeen} vaults seen, {vaultsComplete} read completely, {vaultsSeen - vaultsComplete} not read."));
    Console.WriteLine(Text($"{certificatesRead} certificates read, {certificatesOfConcern} of concern."));
    return 0;
}
catch (AuthenticationFailedException exception)
{
    Console.Error.WriteLine("Sign-in failed. Running 'az login' is one way to sign in.");
    Console.Error.WriteLine(exception.Message);
    return 1;
}
catch (RequestFailedException exception)
{
    Console.Error.WriteLine(Text($"Azure refused the request: status {exception.Status}, error code {exception.ErrorCode}."));
    return 1;
}
catch (InvalidDataException exception)
{
    Console.Error.WriteLine(exception.Message);
    return 1;
}
catch (ArgumentException exception)
{
    Console.Error.WriteLine(exception.Message);
    return 1;
}
catch (OperationCanceledException)
{
    Console.Error.WriteLine("Cancelled.");
    return 1;
}

static string Text(FormattableString text) => text.ToString(CultureInfo.InvariantCulture);

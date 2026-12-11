// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

// Lists the Key Vaults of an Azure subscription and reads every certificate in them. For each vault it says how many
// certificates it read and how many are not quantum-safe, and lists those: the verdict, the algorithm that a quantum
// computer breaks, and which to migrate first. It is about post-quantum readiness only: it does not report certificates
// that are about to expire. It only reads: it never changes a vault, and it never reads a secret or a key.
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
using QDay.Core.Model;

if (args is ["--help" or "-h", ..])
{
    Console.WriteLine("Usage: QDay.Samples.KeyVaultCertificates [subscription-id]");
    Console.WriteLine();
    Console.WriteLine("Lists the Key Vaults of a subscription and the certificates in them that are not quantum-safe.");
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
var vaultsPartly = 0;
var certificatesRead = 0;
var certificatesNotSafe = 0;
string[] header = ["Safety", "Certificate", "Algorithm", "Migrate first"];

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

    if (subscriptionIds.Count == 0)
    {
        Console.WriteLine("No subscription was found. Sign in with an account that can see one, or pass a subscription ID.");
        return 1;
    }

    foreach (var subscriptionId in subscriptionIds)
    {
        Console.WriteLine();
        Console.WriteLine(Text($"Subscription {subscriptionId}"));

        var vaultsInSubscription = 0;

        // A program that already has a vault URI (from the Azure SDK, configuration or infrastructure code) needs no listing:
        // it calls scanner.GetCertificatesAsync(new Uri("https://<vault-name>.vault.azure.net")). A program that wants only the
        // certificates that have a finding calls scanner.GetVulnerableCertificatesAsync instead.
        await foreach (var vault in scanner.GetKeyVaultsAsync(subscriptionId, cancellationToken))
        {
            // Every certificate that was read, not only those with a finding. IsQuantumSafe says whether one is safe; the priority and the score say which to migrate first.
            var scan = await scanner.GetCertificatesAsync(vault, cancellationToken);
            var notSafe = scan.Certificates.Where(certificate => !certificate.IsQuantumSafe).ToList();

            vaultsSeen++;
            vaultsInSubscription++;
            vaultsComplete += scan.IsComplete ? 1 : 0;
            vaultsPartly += !scan.IsComplete && scan.CertificatesExamined > 0 ? 1 : 0;
            certificatesRead += scan.CertificatesExamined;
            certificatesNotSafe += notSafe.Count;

            Console.WriteLine();
            Console.WriteLine(Text($"  {vault.Name} ({vault.Location})"));

            foreach (var skipped in scan.Skipped)
            {
                Console.WriteLine(Text($"    {Describe(skipped)}not read: {skipped.Reason} ({skipped.ErrorCode})"));
            }

            Console.WriteLine(Text($"    {scan.CertificatesExamined} certificates read, {notSafe.Count} not quantum-safe"));

            if (notSafe.Count > 0)
            {
                var rows = new List<string[]> { header };
                rows.AddRange(notSafe.Select(certificate =>
                {
                    // The algorithm that raised the first finding, else the first algorithm that is as unsafe as the verdict.
                    var algorithm = certificate.Findings.Count > 0
                        ? certificate.Findings[0].Algorithm.Algorithm.Name
                        : certificate.Asset.Algorithms.FirstOrDefault(use => use.Algorithm.Safety == certificate.Safety)?.Algorithm.Name ?? "unknown";
                    return new[]
                    {
                        certificate.Safety.ToString(),
                        certificate.Asset.Name,
                        algorithm,
                        Text($"{certificate.Priority} ({certificate.Score})"),
                    };
                }));

                var widths = Enumerable.Range(0, header.Length).Select(column => rows.Max(row => row[column].Length)).ToArray();
                foreach (var row in rows)
                {
                    Console.WriteLine("    " + string.Join("  ", row.Select((cell, column) => cell.PadRight(widths[column]))).TrimEnd());
                }
            }
        }

        if (vaultsInSubscription == 0)
        {
            Console.WriteLine("  no Key Vaults visible: check the subscription ID and your access");
        }
    }

    Console.WriteLine();
    Console.WriteLine(Text($"{vaultsSeen} vaults seen, {vaultsComplete} read completely, {vaultsPartly} read partly, {vaultsSeen - vaultsComplete - vaultsPartly} not read."));
    Console.WriteLine(Text($"{certificatesRead} certificates read, {certificatesNotSafe} not quantum-safe."));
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

// Says what a skipped entry is about, with a trailing space: nothing for the vault itself, "certificate {name} " for one certificate (its name is what
// follows /certificates/ in the resource ID), or "a certificate " when no name follows.
static string Describe(SkippedResource skipped)
{
    if (skipped.ResourceType != "Microsoft.KeyVault/vaults/certificates")
    {
        return string.Empty;
    }

    const string Marker = "/certificates/";
    var at = skipped.ResourceId.LastIndexOf(Marker, StringComparison.Ordinal);
    var name = at < 0 ? string.Empty : skipped.ResourceId[(at + Marker.Length)..];
    return name.Length == 0 ? "a certificate " : "certificate " + name + " ";
}

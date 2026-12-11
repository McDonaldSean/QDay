// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

// Lists the Key Vaults of an Azure subscription and reads every certificate and every standalone key in them. For each vault it
// says how many certificates and keys it read and how many are not quantum-safe, and lists those: the verdict, the algorithm that a
// quantum computer breaks, and which to migrate first. A key that backs a certificate is left out of the keys: it is reported with its
// certificate. It is about post-quantum readiness only: it does not report certificates that are about to expire. It only reads: it
// never changes a vault, and it never reads a secret or a private key, only the public part of each certificate and key.
//
// Run it from the repository root, after signing in (for example with "az login"):
//
//   dotnet run --project samples/QDay.Samples.KeyVaultCertificates -- [subscription-id]
//
// The subscription is the first argument, else the environment variable AZURE_SUBSCRIPTION_ID, else every
// subscription the signed-in account can see. The account needs the Reader role on the subscription and a role
// that can read certificates and keys in each vault (for example Key Vault Reader).

using System.Globalization;

using Azure;
using Azure.Identity;
using Azure.ResourceManager;

using QDay.Azure;
using QDay.Core.Algorithms;
using QDay.Core.Model;
using QDay.Core.Scoring;

if (args is ["--help" or "-h", ..])
{
    Console.WriteLine("Usage: QDay.Samples.KeyVaultCertificates [subscription-id]");
    Console.WriteLine();
    Console.WriteLine("Lists the Key Vaults of a subscription and the certificates and keys in them that are not quantum-safe.");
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
var keysRead = 0;
var keysNotSafe = 0;
string[] header = ["Safety", "Certificate", "Algorithm", "Migrate first"];
string[] keyHeader = ["Safety", "Key", "Algorithm", "Migrate first"];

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

            // The keys of the same vault: the standalone ones, each with a verdict. The key behind a certificate is not here; the certificate carries it.
            var keyScan = await scanner.GetKeysAsync(vault, cancellationToken);
            var keysNotSafeInVault = keyScan.Keys.Where(key => !key.IsQuantumSafe).ToList();

            var complete = scan.IsComplete && keyScan.IsComplete;
            vaultsComplete += complete ? 1 : 0;
            vaultsPartly += !complete && scan.CertificatesExamined + keyScan.KeysExamined > 0 ? 1 : 0;
            certificatesRead += scan.CertificatesExamined;
            certificatesNotSafe += notSafe.Count;
            keysRead += keyScan.KeysExamined;
            keysNotSafe += keysNotSafeInVault.Count;

            Console.WriteLine();
            Console.WriteLine(Text($"  {vault.Name} ({vault.Location})"));

            // What could not be read. A vault that refuses is said once for its certificates and once for its keys.
            foreach (var skipped in scan.Skipped)
            {
                Console.WriteLine(Text($"    {What(skipped, "certificate")} not read: {skipped.Reason} ({skipped.ErrorCode})"));
            }

            foreach (var skipped in keyScan.Skipped)
            {
                Console.WriteLine(Text($"    {What(skipped, "key")} not read: {skipped.Reason} ({skipped.ErrorCode})"));
            }

            Console.WriteLine(Text($"    {scan.CertificatesExamined} certificates read, {notSafe.Count} not quantum-safe"));

            PrintTable(header, notSafe.Select(certificate => (certificate.Safety, certificate.Asset.Name, certificate.Findings, certificate.Asset.Algorithms, certificate.Priority, certificate.Score)));

            Console.WriteLine(Text($"    {keyScan.KeysExamined} keys read, {keysNotSafeInVault.Count} not quantum-safe"));
            PrintTable(keyHeader, keysNotSafeInVault.Select(key => (key.Safety, key.Asset.Name, key.Findings, key.Asset.Algorithms, key.Priority, key.Score)));

            if (keyScan.CertificateKeysSkipped > 0)
            {
                Console.WriteLine(Text($"    {keyScan.CertificateKeysSkipped} keys back a certificate and are not listed as keys: the certificate carries them"));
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
    Console.WriteLine(Text($"{keysRead} keys read, {keysNotSafe} not quantum-safe."));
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

// Prints the rows that are not quantum-safe as a table under the vault, or nothing when there are none.
static void PrintTable(
    string[] header,
    IEnumerable<(QuantumSafety Safety, string Name, IReadOnlyList<Finding> Findings, IReadOnlyList<AlgorithmUse> Algorithms, FindingPriority Priority, int Score)> items)
{
    var rows = new List<string[]> { header };
    rows.AddRange(items.Select(item =>
    {
        // The algorithm that raised the first finding, else the first algorithm that is as unsafe as the verdict.
        var algorithm = item.Findings.Count > 0
            ? item.Findings[0].Algorithm.Algorithm.Name
            : item.Algorithms.FirstOrDefault(use => use.Algorithm.Safety == item.Safety)?.Algorithm.Name ?? "unknown";
        return new[] { item.Safety.ToString(), item.Name, algorithm, Text($"{item.Priority} ({item.Score})") };
    }));

    if (rows.Count == 1)
    {
        return;
    }

    var widths = Enumerable.Range(0, header.Length).Select(column => rows.Max(row => row[column].Length)).ToArray();
    foreach (var row in rows)
    {
        Console.WriteLine("    " + string.Join("  ", row.Select((cell, column) => cell.PadRight(widths[column]))).TrimEnd());
    }
}

// Says what a skipped entry is about: "certificate {name}" or "key {name}" for one of them (its name is what follows /certificates/ or /keys/ in the
// resource ID), and "certificates" or "keys" when the entry is about all of them in the vault.
static string What(SkippedResource skipped, string kind)
{
    // One certificate or key has a vault address as its ID (https://{vault}/keys/{name}); the vault itself has its Resource Manager ID or its bare address.
    var marker = "/" + kind + "s/";
    var at = skipped.ResourceId.StartsWith("https://", StringComparison.Ordinal) ? skipped.ResourceId.LastIndexOf(marker, StringComparison.Ordinal) : -1;
    return at < 0 ? kind + "s" : kind + " " + skipped.ResourceId[(at + marker.Length)..];
}

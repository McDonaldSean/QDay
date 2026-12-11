// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

// Lists the certificates and keys in the Key Vaults of a subscription that are not quantum-safe. It only reads.
//
//   az login
//   dotnet run --project samples/QDay.Samples.KeyVaultCertificates -- <subscription-id>

using Azure.Identity;

using QDay.Azure;

if (args.Length != 1)
{
    Console.WriteLine("Usage: QDay.Samples.KeyVaultCertificates <subscription-id>");
    return 1;
}

var scanner = new AzureKeyVaultScanner(new DefaultAzureCredential());

await foreach (var vault in scanner.GetKeyVaultsAsync(args[0]))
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

    // A vault that could not be read completely says so, so that an empty list is not taken for a safe vault.
    if (!certificates.IsComplete || !keys.IsComplete)
    {
        Console.WriteLine("  not everything in this vault could be read");
    }
}

return 0;

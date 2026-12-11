// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Azure;

/// <summary>The kind of service client QDay builds. <see cref="AzureScanOptions.ConfigureClientOptions"/> is called once for each kind.</summary>
public enum AzureClientKind
{
    /// <summary>The Resource Manager client, also used for Resource Graph. Its options are an <c>ArmClientOptions</c>.</summary>
    ResourceManager = 0,

    /// <summary>The Key Vault certificate client. Its options are a <c>CertificateClientOptions</c>.</summary>
    KeyVaultCertificates = 1,

    /// <summary>The Key Vault key client. Its options are a <c>KeyClientOptions</c>.</summary>
    KeyVaultKeys = 2,
}

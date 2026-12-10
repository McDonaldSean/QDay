// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Azure;

/// <summary>The national cloud a scan talks to. It decides the Resource Manager endpoint, the sign-in authority and the Key Vault host suffix.</summary>
public enum AzureCloud
{
    /// <summary>The public cloud (Resource Manager at management.azure.com, vaults under vault.azure.net).</summary>
    Public = 0,

    /// <summary>The US Government cloud (vaults under vault.usgovcloudapi.net).</summary>
    UsGovernment = 1,

    /// <summary>The China cloud (vaults under vault.azure.cn).</summary>
    China = 2,
}

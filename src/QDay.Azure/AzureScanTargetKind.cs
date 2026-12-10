// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Azure;

/// <summary>What an <see cref="AzureScanTarget"/> names.</summary>
public enum AzureScanTargetKind
{
    /// <summary>Every subscription the credential can see.</summary>
    AllSubscriptions = 0,

    /// <summary>One subscription.</summary>
    Subscription = 1,

    /// <summary>Every subscription under one management group.</summary>
    ManagementGroup = 2,

    /// <summary>One Key Vault, named by its URI.</summary>
    KeyVault = 3,
}

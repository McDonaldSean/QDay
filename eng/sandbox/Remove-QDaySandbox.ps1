# Copyright (c) Sean McDonald
# SPDX-License-Identifier: Apache-2.0
#Requires -Version 7.4

<#
.SYNOPSIS
Deletes the QDay sandbox created by New-QDaySandbox.ps1 and purges its soft-deleted vaults.

.DESCRIPTION
Refuses to delete a resource group that does not carry the tag purpose=qday-sandbox.
Deletes the resource group and waits for it, then purges the soft-deleted vaults that came from it
(names starting with "kvqday" whose tags mark them as sandbox vaults), then removes
eng/sandbox/.sandbox.local.json. Uses only the Azure CLI.

When the sandbox used an existing vault as its main vault (New-QDaySandbox.ps1 -MainVaultName), that
vault is never deleted or changed. Only the certificates and the standalone test keys in it that
carry both sandbox tags (purpose=qday-sandbox and createdBy=qday-sandbox-script) are deleted and
purged. A key that backs a certificate (listed with "managed") goes away with its certificate and is
never deleted here. Deleting keys needs a role such as Key Vault Crypto Officer; without it the keys
are reported and left, and the script goes on. In a vault the scripts created, the keys go away with
the vault.

.PARAMETER ResourceGroupName
Resource group to delete. Default qday-sandbox.

.PARAMETER MainVaultName
The existing vault that holds the test certificates. When omitted, the name stored in
eng/sandbox/.sandbox.local.json is used, if any.

.PARAMETER KeepSoftDeleted
Skip the purge. Deleted vaults, certificates and keys stay soft-deleted until their retention ends, and
their names stay reserved until then.

.EXAMPLE
./Remove-QDaySandbox.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateNotNullOrEmpty()]
    [string]$ResourceGroupName = 'qday-sandbox',

    [ValidatePattern('^[a-zA-Z][a-zA-Z0-9-]{1,22}[a-zA-Z0-9]$')]
    [string]$MainVaultName,

    [switch]$KeepSoftDeleted
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:LocalStatePath = Join-Path $PSScriptRoot '.sandbox.local.json'

function Invoke-Az {
    # Runs az with an argument array. Never prints arguments or standard output.
    param(
        [Parameter(Mandatory)][string[]]$Arguments,
        [switch]$AllowFailure
    )

    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $lines = @(& az @Arguments --only-show-errors --output json 2>&1)
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previous
    }

    $stdout = (@($lines | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] }) -join "`n").Trim()
    $stderr = (@($lines | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | ForEach-Object { $_.ToString() }) -join "`n").Trim()

    if ($exitCode -ne 0 -and -not $AllowFailure) {
        $words = @()
        foreach ($word in $Arguments) { if ($word.StartsWith('-')) { break }; $words += $word }
        $what = $words -join ' '
        throw "az $what failed (exit code $exitCode): $stderr"
    }

    $data = $null
    if ($exitCode -eq 0 -and $stdout.Length -gt 0) {
        try { $data = ConvertFrom-Json -InputObject $stdout -NoEnumerate } catch { $data = $null }
    }

    [pscustomobject]@{ ExitCode = $exitCode; Error = $stderr; Data = $data }
}

function Invoke-AzWrite {
    # Same as Invoke-Az but only runs when -WhatIf is not in effect. Returns $null under -WhatIf.
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$Description,
        [Parameter(Mandatory)][string[]]$Arguments,
        [switch]$AllowFailure
    )

    if ($PSCmdlet.ShouldProcess($Description, 'az')) {
        return Invoke-Az -Arguments $Arguments -AllowFailure:$AllowFailure
    }
    return $null
}

function Get-Prop {
    # Null-safe nested property lookup that works under strict mode.
    param($Object, [Parameter(Mandatory)][string[]]$Path)
    $current = $Object
    foreach ($segment in $Path) {
        if ($null -eq $current) { return $null }
        $property = $current.PSObject.Properties[$segment]
        if ($null -eq $property) { return $null }
        $current = $property.Value
    }
    return $current
}

function Test-SandboxTags {
    # True only when both tags the create script sets are present.
    param($Tags)
    return ([string](Get-Prop $Tags 'purpose') -eq 'qday-sandbox') -and
    ([string](Get-Prop $Tags 'createdBy') -eq 'qday-sandbox-script')
}

function Get-ItemName {
    # Name of a certificate or key list entry; falls back to the last segment of its id (kid for a key).
    param($Item)
    $name = [string](Get-Prop $Item 'name')
    if (-not $name) { $name = ([string](Get-Prop $Item 'id')).TrimEnd('/').Split('/')[-1] }
    if (-not $name) { $name = ([string](Get-Prop $Item 'kid')).TrimEnd('/').Split('/')[-1] }
    return $name
}

if ($null -eq (Get-Command az -ErrorAction SilentlyContinue)) {
    throw 'The Azure CLI (az) is not installed or not on PATH.'
}

$account = Invoke-Az -Arguments @('account', 'show') -AllowFailure
if ($account.ExitCode -ne 0 -or $null -eq $account.Data) {
    throw 'Not signed in to the Azure CLI. Run "az login", then "az account set" to pick the subscription.'
}
Write-Host "Subscription: $([string](Get-Prop $account.Data 'name'))"

# The existing main vault, if the sandbox used one: from the parameter, else from the state file.
$existingMainVault = $MainVaultName
if (-not $existingMainVault -and [System.IO.File]::Exists($script:LocalStatePath)) {
    try {
        $state = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($script:LocalStatePath))
        $existingMainVault = [string](Get-Prop $state 'existingMainVault')
    }
    catch {
        Write-Warning 'The local state file could not be read. Pass -MainVaultName if the test certificates are in an existing vault.'
    }
}

# Safety checks: a group that exists must be marked as a sandbox, and there must be something to do.
$group = Invoke-Az -Arguments @('group', 'show', '--name', $ResourceGroupName) -AllowFailure
$groupExists = ($group.ExitCode -eq 0 -and $null -ne $group.Data)
if ($groupExists -and [string](Get-Prop $group.Data 'tags', 'purpose') -ne 'qday-sandbox') {
    throw "Resource group '$ResourceGroupName' is not tagged purpose=qday-sandbox. Refusing to delete it. Nothing was changed."
}
if (-not $groupExists -and -not $existingMainVault) {
    throw "Resource group '$ResourceGroupName' does not exist in this subscription. Nothing was changed."
}

$removed = [System.Collections.Generic.List[string]]::new()

# Test certificates in an existing main vault. The vault itself is left alone.
if ($existingMainVault) {
    $listing = Invoke-Az -Arguments @('keyvault', 'certificate', 'list', '--vault-name', $existingMainVault)
    $ours = @(@($listing.Data) | Where-Object { Test-SandboxTags (Get-Prop $_ 'tags') } | ForEach-Object { Get-ItemName $_ } | Where-Object { $_ })
    $deletedNow = [System.Collections.Generic.List[string]]::new()
    $certificateNames = [System.Collections.Generic.List[string]]::new()

    foreach ($name in $ours) {
        $deleted = Invoke-AzWrite -Description "delete certificate $name from vault $existingMainVault" -Arguments @(
            'keyvault', 'certificate', 'delete', '--vault-name', $existingMainVault, '--name', $name)
        if ($null -ne $deleted) {
            $deletedNow.Add($name)
            $removed.Add("certificate $name from vault $existingMainVault")
        }
    }
    if ($ours.Count -eq 0) { Write-Host "No sandbox certificates found in vault $existingMainVault." }

    if ($KeepSoftDeleted) {
        Write-Host "Skipping certificate purge (-KeepSoftDeleted). The certificate names stay reserved in $existingMainVault until its retention ends."
    }
    elseif ($WhatIfPreference) {
        foreach ($name in $ours) { Write-Host "What if: would purge soft-deleted certificate $name from vault $existingMainVault" }
    }
    else {
        # Purge what was just deleted, plus sandbox certificates left soft-deleted by an earlier run.
        $toPurge = [System.Collections.Generic.List[string]]::new()
        foreach ($name in $deletedNow) { $toPurge.Add($name) }
        $softDeleted = Invoke-Az -Arguments @('keyvault', 'certificate', 'list-deleted', '--vault-name', $existingMainVault) -AllowFailure
        foreach ($item in @($softDeleted.Data)) {
            $name = Get-ItemName $item
            if ($name -and (Test-SandboxTags (Get-Prop $item 'tags')) -and -not $toPurge.Contains($name)) { $toPurge.Add($name) }
        }

        foreach ($name in $toPurge) {
            # A purge is refused while the delete is still in progress, so retry for a while.
            $deadline = [DateTime]::UtcNow.AddSeconds(120)
            $purged = $false
            do {
                $attempt = Invoke-Az -Arguments @('keyvault', 'certificate', 'purge', '--vault-name', $existingMainVault, '--name', $name) -AllowFailure
                if ($attempt.ExitCode -eq 0) { $purged = $true; break }
                Start-Sleep -Seconds 5
            } while ([DateTime]::UtcNow -lt $deadline)

            if ($purged) { $removed.Add("purged certificate $name") }
            else { Write-Warning "Could not purge certificate $name from vault ${existingMainVault}. It stays soft-deleted until the vault's retention ends." }
        }
        foreach ($name in $toPurge) { $certificateNames.Add($name) }
    }

    # Standalone test keys in the same vault: both sandbox tags and not managed. A key that backs a
    # certificate went away with its certificate above and is never deleted here, nor is a key that
    # bears the name of a certificate. The default listing leaves managed keys out; the check is kept anyway.
    foreach ($name in $ours) { $certificateNames.Add($name) }
    $keyListing = Invoke-Az -Arguments @('keyvault', 'key', 'list', '--vault-name', $existingMainVault) -AllowFailure
    if ($keyListing.ExitCode -ne 0) {
        Write-Warning "Could not list keys in vault $existingMainVault, so no test keys were removed. The signed-in identity needs a role such as Key Vault Crypto Officer there."
    }
    else {
        $ourKeys = @(@($keyListing.Data) |
                Where-Object { (Test-SandboxTags (Get-Prop $_ 'tags')) -and ((Get-Prop $_ 'managed') -ne $true) } |
                ForEach-Object { Get-ItemName $_ } |
                Where-Object { $_ -and -not $certificateNames.Contains($_) })
        $deletedKeysNow = [System.Collections.Generic.List[string]]::new()

        foreach ($name in $ourKeys) {
            $deleted = Invoke-AzWrite -Description "delete key $name from vault $existingMainVault" -Arguments @(
                'keyvault', 'key', 'delete', '--vault-name', $existingMainVault, '--name', $name)
            if ($null -ne $deleted) {
                $deletedKeysNow.Add($name)
                $removed.Add("key $name from vault $existingMainVault")
            }
        }
        if ($ourKeys.Count -eq 0) { Write-Host "No sandbox keys found in vault $existingMainVault." }

        if ($KeepSoftDeleted) {
            Write-Host "Skipping key purge (-KeepSoftDeleted). The key names stay reserved in $existingMainVault until its retention ends."
        }
        elseif ($WhatIfPreference) {
            foreach ($name in $ourKeys) { Write-Host "What if: would purge soft-deleted key $name from vault $existingMainVault" }
        }
        else {
            # Purge what was just deleted, plus sandbox keys left soft-deleted by an earlier run.
            $keysToPurge = [System.Collections.Generic.List[string]]::new()
            foreach ($name in $deletedKeysNow) { $keysToPurge.Add($name) }
            $softDeletedKeys = Invoke-Az -Arguments @('keyvault', 'key', 'list-deleted', '--vault-name', $existingMainVault) -AllowFailure
            foreach ($item in @($softDeletedKeys.Data)) {
                $name = Get-ItemName $item
                if ($name -and (Test-SandboxTags (Get-Prop $item 'tags')) -and ((Get-Prop $item 'managed') -ne $true) -and
                    -not $certificateNames.Contains($name) -and -not $keysToPurge.Contains($name)) { $keysToPurge.Add($name) }
            }

            foreach ($name in $keysToPurge) {
                # A purge is refused while the delete is still in progress, so retry for a while.
                $deadline = [DateTime]::UtcNow.AddSeconds(120)
                $purged = $false
                do {
                    $attempt = Invoke-Az -Arguments @('keyvault', 'key', 'purge', '--vault-name', $existingMainVault, '--name', $name) -AllowFailure
                    if ($attempt.ExitCode -eq 0) { $purged = $true; break }
                    Start-Sleep -Seconds 5
                } while ([DateTime]::UtcNow -lt $deadline)

                if ($purged) { $removed.Add("purged key $name") }
                else { Write-Warning "Could not purge key $name from vault ${existingMainVault}. It stays soft-deleted until the vault's retention ends." }
            }
        }
    }
}

# Remember the sandbox vault names before the group disappears.
$sandboxVaults = @()
if ($groupExists) {
    $vaultList = Invoke-Az -Arguments @('keyvault', 'list', '--resource-group', $ResourceGroupName)
    $sandboxVaults = @(@($vaultList.Data) |
            ForEach-Object { [string](Get-Prop $_ 'name') } |
            Where-Object { $_ -and $_.StartsWith('kvqday', [StringComparison]::Ordinal) })

    # Delete the resource group and wait for it (az waits unless --no-wait is given).
    if ($PSCmdlet.ShouldProcess($ResourceGroupName, 'Delete resource group')) {
        [void](Invoke-Az -Arguments @('group', 'delete', '--name', $ResourceGroupName, '--yes'))
        $removed.Add("resource group $ResourceGroupName")
    }
    else {
        Write-Host "What if: would delete resource group $ResourceGroupName with vaults: $($sandboxVaults -join ', ')"
    }
}
else {
    Write-Host "Resource group '$ResourceGroupName' does not exist, so there is no group to delete."
}

# Purge the soft-deleted sandbox vaults.
if ($KeepSoftDeleted) {
    Write-Host 'Skipping vault purge (-KeepSoftDeleted). The vault names stay reserved until the 7-day retention ends.'
}
elseif ($WhatIfPreference) {
    foreach ($name in $sandboxVaults) { Write-Host "What if: would purge soft-deleted vault $name" }
}
else {
    $deleted = Invoke-Az -Arguments @('keyvault', 'list-deleted', '--resource-type', 'vault')
    foreach ($vault in @($deleted.Data)) {
        $name = [string](Get-Prop $vault 'name')
        if (-not $name -or -not $name.StartsWith('kvqday', [StringComparison]::Ordinal)) { continue }

        $tags = Get-Prop $vault 'properties', 'tags'
        if ($null -eq $tags) { $tags = Get-Prop $vault 'tags' }
        if ([string](Get-Prop $tags 'purpose') -ne 'qday-sandbox') { continue }

        $vaultId = [string](Get-Prop $vault 'properties', 'vaultId')
        $fromThisGroup = ($sandboxVaults -contains $name) -or
        ($vaultId -match "/resourceGroups/$([regex]::Escape($ResourceGroupName))/")
        if (-not $fromThisGroup) { continue }

        $location = [string](Get-Prop $vault 'properties', 'location')
        if (-not $location) { $location = [string](Get-Prop $vault 'location') }
        if (-not $location) { Write-Warning "Cannot purge ${name}: its location is unknown."; continue }

        $purged = Invoke-AzWrite -Description "purge soft-deleted vault $name" -Arguments @('keyvault', 'purge', '--name', $name, '--location', $location)
        if ($null -ne $purged) { $removed.Add("purged vault $name") }
    }
}

if ($PSCmdlet.ShouldProcess($script:LocalStatePath, 'Remove local state file')) {
    if ([System.IO.File]::Exists($script:LocalStatePath)) {
        [System.IO.File]::Delete($script:LocalStatePath)
        $removed.Add('eng/sandbox/.sandbox.local.json')
    }
}

Write-Host ''
if ($removed.Count -eq 0) {
    Write-Host 'Nothing was removed.'
}
else {
    Write-Host 'Removed:'
    foreach ($item in $removed) { Write-Host "  $item" }
}

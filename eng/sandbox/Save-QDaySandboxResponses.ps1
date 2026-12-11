# Copyright (c) Sean McDonald
# SPDX-License-Identifier: Apache-2.0

<#
.SYNOPSIS
Records raw Azure responses from the QDay sandbox into a git-ignored folder.

.DESCRIPTION
Sends the same kinds of request the scanner sends and saves each response as one JSON file:
Resource Manager (subscriptions, tenants), Resource Graph queries (by subscription and by
management group), the Key Vault certificate endpoints of the sandbox vaults, including the
vaults that refuse access, and the Key Vault key endpoints (GET /keys and GET /keys/{name}) of the
main vault and of the vaults that refuse access. The key exchanges are recorded last, so the file
numbers of the other exchanges do not change.

Read-only: every request is a GET, except the Resource Graph query, which is a POST that only reads.
It never calls a /secrets endpoint and never writes to /keys (no create, sign, wrap or any other
operation). Access tokens stay in memory: no request header is written to disk or printed.

The output is RAW. It contains real subscription, tenant and object IDs, vault names and the client
IP address. Keep it in the git-ignored recordings/ folder and run ConvertTo-QDayFixtures.ps1 to
produce what may be committed.

.PARAMETER OutputDirectory
Folder for the raw recordings. Must be inside a folder named "recordings".

.PARAMETER StatePath
The state file written by New-QDaySandbox.ps1. Default: .sandbox.local.json next to this script.

.PARAMETER KeyVaultApiVersion
Key Vault API version to record with. Use the version the pinned Key Vault SDK sends.

.EXAMPLE
./Save-QDaySandboxResponses.ps1 -OutputDirectory ../../recordings/2026-12-10
#>
#Requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$StatePath = (Join-Path $PSScriptRoot '.sandbox.local.json'),
    [string]$KeyVaultApiVersion = '2026-04-01'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$target = [System.IO.Path]::GetFullPath($OutputDirectory)
if (@($target -split '[\\/]') -notcontains 'recordings') {
    throw 'Raw recordings must go into a folder named "recordings" (it is git-ignored). Choose an -OutputDirectory below such a folder.'
}
if (-not [System.IO.File]::Exists($StatePath)) {
    throw "State file '$StatePath' not found. Run New-QDaySandbox.ps1 first."
}

function Get-AzValue {
    # Returns one value from az as text. Never prints it.
    param([Parameter(Mandatory)][string[]]$Arguments)
    $out = & az @Arguments --only-show-errors --output tsv 2>$null
    if ($LASTEXITCODE -ne 0) { throw "az $($Arguments[0..1] -join ' ') failed (exit code $LASTEXITCODE)." }
    return ($out -join '').Trim()
}

$state = Get-Content -Raw -LiteralPath $StatePath | ConvertFrom-Json
[void][System.IO.Directory]::CreateDirectory($target)

$subscriptionId = Get-AzValue -Arguments @('account', 'show', '--query', 'id')
$armToken = Get-AzValue -Arguments @('account', 'get-access-token', '--resource', 'https://management.azure.com', '--query', 'accessToken')
$vaultToken = Get-AzValue -Arguments @('account', 'get-access-token', '--resource', 'https://vault.azure.net', '--query', 'accessToken')

$script:index = [System.Collections.Generic.List[object]]::new()
$script:sequence = 0

function Save-Exchange {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Method,
        [Parameter(Mandatory)][string]$Url,
        [string]$Token,
        [string]$Body
    )

    $headers = @{ Accept = 'application/json' }
    if ($Token) { $headers.Authorization = "Bearer $Token" }
    $parameters = @{ Method = $Method; Uri = $Url; Headers = $headers; SkipHttpErrorCheck = $true; MaximumRedirection = 0; TimeoutSec = 60 }
    if ($Body) { $parameters.Body = $Body; $parameters.ContentType = 'application/json' }

    $status = 0; $responseHeaders = [ordered]@{}; $text = ''; $failure = $null
    try {
        $response = Invoke-WebRequest @parameters
        $status = [int]$response.StatusCode
        foreach ($key in ($response.Headers.Keys | Sort-Object)) { $responseHeaders[$key] = (@($response.Headers[$key]) -join ', ') }
        $text = if ($response.Content -is [byte[]]) { [System.Text.Encoding]::UTF8.GetString($response.Content) } else { [string]$response.Content }
    }
    catch {
        $failure = $_.Exception.GetType().FullName + ': ' + $_.Exception.Message
    }

    $script:sequence++
    $file = '{0:d3}-{1}.json' -f $script:sequence, $Name
    $record = [ordered]@{
        name     = $Name
        request  = [ordered]@{ method = $Method; url = $Url; authenticated = [bool]$Token; body = $Body }
        response = [ordered]@{ status = $status; headers = $responseHeaders; body = $text }
        failure  = $failure
    }
    [System.IO.File]::WriteAllText((Join-Path $target $file), ($record | ConvertTo-Json -Depth 6))
    $script:index.Add([pscustomobject]@{ File = $file; Status = $status; Bytes = $text.Length; Failed = [bool]$failure })

    $parsed = $null
    if ($text) { try { $parsed = $text | ConvertFrom-Json -Depth 64 } catch { $parsed = $null } }
    return [pscustomobject]@{ Status = $status; Json = $parsed }
}

function Get-OptionalProperty {
    param($Object, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Object) { return $null }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

# ---- Resource Manager -------------------------------------------------------------------------
$arm = 'https://management.azure.com'
$missingSubscriptionId = '00000000-0000-0000-0000-00000000dead'     # made up: no such subscription
[void](Save-Exchange -Name 'arm-subscriptions' -Method GET -Url "$arm/subscriptions?api-version=2022-12-01" -Token $armToken)
[void](Save-Exchange -Name 'arm-tenants' -Method GET -Url "$arm/tenants?api-version=2022-12-01" -Token $armToken)
[void](Save-Exchange -Name 'arm-subscription' -Method GET -Url "$arm/subscriptions/${subscriptionId}?api-version=2022-12-01" -Token $armToken)
[void](Save-Exchange -Name 'arm-subscription-missing' -Method GET -Url "$arm/subscriptions/${missingSubscriptionId}?api-version=2022-12-01" -Token $armToken)

$graphUrl = "$arm/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01"
$vaultQuery = "resources | where type =~ 'microsoft.keyvault/vaults' | project id, name, location, resourceGroup, subscriptionId, tenantId, vaultUri = tostring(properties.vaultUri), enableRbacAuthorization = tobool(properties.enableRbacAuthorization), publicNetworkAccess = tostring(properties.publicNetworkAccess), networkDefaultAction = tostring(properties.networkAcls.defaultAction) | order by id asc"

function New-GraphBody {
    # The keys go out in a fixed order, so a new recording differs from the last one only where Azure's answer does.
    param(
        [Parameter(Mandatory)][string]$Query,
        [string[]]$Subscriptions = @($subscriptionId),
        [string]$ManagementGroup,
        [int]$Top,
        [string]$SkipToken
    )

    $body = [ordered]@{}
    if ($ManagementGroup) { $body['managementGroups'] = @($ManagementGroup) } else { $body['subscriptions'] = @($Subscriptions) }
    $body['query'] = $Query
    $options = [ordered]@{ resultFormat = 'objectArray' }
    if ($Top -gt 0) { $options['$top'] = $Top }
    if ($SkipToken) { $options['$skipToken'] = $SkipToken }
    $body['options'] = $options
    return ($body | ConvertTo-Json -Depth 5 -Compress)
}

[void](Save-Exchange -Name 'graph-vaults-all' -Method POST -Url $graphUrl -Token $armToken -Body (New-GraphBody -Query $vaultQuery))

# Paging: two rows per page, follow $skipToken to the end.
$skipToken = ''; $page = 0
do {
    $page++
    $result = Save-Exchange -Name "graph-vaults-page$page" -Method POST -Url $graphUrl -Token $armToken -Body (New-GraphBody -Query $vaultQuery -Top 2 -SkipToken $skipToken)
    $skipToken = [string](Get-OptionalProperty $result.Json '$skipToken')
} while ($skipToken -and $page -lt 10)

# Several subscriptions in one query, one of which the caller cannot see: what a scan of many subscriptions sends.
[void](Save-Exchange -Name 'graph-vaults-batch' -Method POST -Url $graphUrl -Token $armToken -Body (New-GraphBody -Query $vaultQuery -Subscriptions @($subscriptionId, $missingSubscriptionId)))

# Subscriptions as Resource Graph sees them (used to resolve a management group to subscriptions).
$subscriptionQuery = "resourcecontainers | where type =~ 'microsoft.resources/subscriptions' | project subscriptionId, name, tenantId, state = tostring(properties.state) | order by subscriptionId asc"
[void](Save-Exchange -Name 'graph-subscriptions' -Method POST -Url $graphUrl -Token $armToken -Body (New-GraphBody -Query $subscriptionQuery))

# The same question for a management group. The tenant root group is named after the tenant ID;
# the second name does not exist.
$tenantId = Get-AzValue -Arguments @('account', 'show', '--query', 'tenantId')
[void](Save-Exchange -Name 'graph-subscriptions-mg' -Method POST -Url $graphUrl -Token $armToken -Body (New-GraphBody -Query $subscriptionQuery -ManagementGroup $tenantId))
[void](Save-Exchange -Name 'graph-subscriptions-mg-missing' -Method POST -Url $graphUrl -Token $armToken -Body (New-GraphBody -Query $subscriptionQuery -ManagementGroup 'qday-does-not-exist'))

# The other two resource types of phase 1 (empty unless the sandbox has them), and a query error.
foreach ($type in 'microsoft.web/certificates', 'microsoft.network/applicationgateways') {
    $query = "resources | where type =~ '$type' | project id, name, location, resourceGroup, subscriptionId, tenantId | order by id asc"
    [void](Save-Exchange -Name ('graph-' + ($type -replace '[^a-z]', '-')) -Method POST -Url $graphUrl -Token $armToken -Body (New-GraphBody -Query $query))
}
[void](Save-Exchange -Name 'graph-bad-query' -Method POST -Url $graphUrl -Token $armToken -Body (New-GraphBody -Query 'resources | where nosuchcolumn_qday =='))

# ---- Key Vault data plane ---------------------------------------------------------------------
$v = $KeyVaultApiVersion
$main = ([string]$state.vaults.main.uri).TrimEnd('/')

[void](Save-Exchange -Name 'kv-main-challenge' -Method GET -Url "$main/certificates?api-version=$v&includePending=false")
$list = Save-Exchange -Name 'kv-main-list' -Method GET -Url "$main/certificates?api-version=$v&includePending=false" -Token $vaultToken

# Paging: five per page, follow nextLink to the end.
$next = "$main/certificates?api-version=$v&maxresults=5&includePending=false"; $page = 0
while ($next -and $page -lt 10) {
    $page++
    $result = Save-Exchange -Name "kv-main-list-page$page" -Method GET -Url $next -Token $vaultToken
    $next = [string](Get-OptionalProperty $result.Json 'nextLink')
}

$names = @()
$listed = Get-OptionalProperty $list.Json 'value'
if ($null -ne $listed) { $names = @($listed | ForEach-Object { ([string]$_.id).TrimEnd('/').Split('/')[-1] }) }
foreach ($name in $names) {
    [void](Save-Exchange -Name "kv-main-get-$name" -Method GET -Url "$main/certificates/${name}?api-version=$v" -Token $vaultToken)
    $versions = Save-Exchange -Name "kv-main-versions-$name" -Method GET -Url "$main/certificates/$name/versions?api-version=$v" -Token $vaultToken
    $versionItems = @(Get-OptionalProperty $versions.Json 'value')
    if ($versionItems.Count -gt 1) {
        $number = 0
        foreach ($item in $versionItems) {
            $number++
            $versionId = ([string]$item.id).TrimEnd('/').Split('/')[-1]
            [void](Save-Exchange -Name "kv-main-get-$name-version$number" -Method GET -Url "$main/certificates/$name/${versionId}?api-version=$v" -Token $vaultToken)
        }
    }
}
[void](Save-Exchange -Name 'kv-main-get-missing' -Method GET -Url "$main/certificates/qday-does-not-exist?api-version=$v" -Token $vaultToken)
[void](Save-Exchange -Name 'kv-main-bad-api-version' -Method GET -Url "$main/certificates?api-version=1900-01-01" -Token $vaultToken)

foreach ($kind in 'rbac', 'policy', 'firewall', 'private') {
    $vault = Get-OptionalProperty $state.vaults $kind
    if ($null -eq $vault) { continue }     # a sandbox created before this kind of vault was added
    $base = ([string]$vault.uri).TrimEnd('/')
    [void](Save-Exchange -Name "kv-$kind-challenge" -Method GET -Url "$base/certificates?api-version=$v&includePending=false")
    [void](Save-Exchange -Name "kv-$kind-list" -Method GET -Url "$base/certificates?api-version=$v&includePending=false" -Token $vaultToken)
    [void](Save-Exchange -Name "kv-$kind-get" -Method GET -Url "$base/certificates/rsa2048-leaf?api-version=$v" -Token $vaultToken)
}

# A vault name that does not exist: there is no HTTP response, only a failed connection.
[void](Save-Exchange -Name 'kv-missing-host' -Method GET -Url "https://kvqday$($state.suffix)zz.vault.azure.net/certificates?api-version=$v&includePending=false" -Token $vaultToken)

# ---- Key Vault keys ---------------------------------------------------------------------------
# After everything else, so the numbers in the file names of the exchanges above stay as they were.
[void](Save-Exchange -Name 'kv-main-keys-challenge' -Method GET -Url "$main/keys?api-version=$v")
$keyList = Save-Exchange -Name 'kv-main-keys-list' -Method GET -Url "$main/keys?api-version=$v" -Token $vaultToken

# Paging: three per page, follow nextLink to the end.
$keyItems = [System.Collections.Generic.List[object]]::new()
$next = "$main/keys?api-version=$v&maxresults=3"; $page = 0
while ($next -and $page -lt 20) {
    $page++
    $result = Save-Exchange -Name "kv-main-keys-list-page$page" -Method GET -Url $next -Token $vaultToken
    $pageItems = Get-OptionalProperty $result.Json 'value'
    if ($null -ne $pageItems) { foreach ($item in @($pageItems)) { $keyItems.Add($item) } }
    $next = [string](Get-OptionalProperty $result.Json 'nextLink')
}
if ($keyItems.Count -eq 0) {
    $listedKeys = Get-OptionalProperty $keyList.Json 'value'
    if ($null -ne $listedKeys) { foreach ($item in @($listedKeys)) { $keyItems.Add($item) } }
}

# Every key that does not back a certificate, and one that does (rsa2048-leaf when it is there).
$standaloneKeys = [System.Collections.Generic.List[string]]::new()
$managedKeys = [System.Collections.Generic.List[string]]::new()
foreach ($item in $keyItems) {
    $keyName = ([string](Get-OptionalProperty $item 'kid')).TrimEnd('/').Split('/')[-1]
    if (-not $keyName) { continue }
    if ((Get-OptionalProperty $item 'managed') -eq $true) {
        if (-not $managedKeys.Contains($keyName)) { $managedKeys.Add($keyName) }
    }
    elseif (-not $standaloneKeys.Contains($keyName)) { $standaloneKeys.Add($keyName) }
}
$managedKey = if ($managedKeys.Contains('rsa2048-leaf')) { 'rsa2048-leaf' } elseif ($managedKeys.Count -gt 0) { $managedKeys[0] } else { $null }

foreach ($keyName in $standaloneKeys) {
    [void](Save-Exchange -Name "kv-main-keys-get-$keyName" -Method GET -Url "$main/keys/${keyName}?api-version=$v" -Token $vaultToken)
}
if ($managedKey) {
    [void](Save-Exchange -Name "kv-main-keys-get-$managedKey" -Method GET -Url "$main/keys/${managedKey}?api-version=$v" -Token $vaultToken)
}
[void](Save-Exchange -Name 'kv-main-keys-get-missing' -Method GET -Url "$main/keys/qday-does-not-exist?api-version=$v" -Token $vaultToken)
[void](Save-Exchange -Name 'kv-main-keys-bad-api-version' -Method GET -Url "$main/keys?api-version=1900-01-01" -Token $vaultToken)

foreach ($kind in 'rbac', 'policy', 'firewall', 'private') {
    $vault = Get-OptionalProperty $state.vaults $kind
    if ($null -eq $vault) { continue }
    $base = ([string]$vault.uri).TrimEnd('/')
    [void](Save-Exchange -Name "kv-$kind-keys-challenge" -Method GET -Url "$base/keys?api-version=$v")
    [void](Save-Exchange -Name "kv-$kind-keys-list" -Method GET -Url "$base/keys?api-version=$v" -Token $vaultToken)
}

$armToken = $null; $vaultToken = $null
foreach ($entry in $script:index) {
    Write-Host ('{0,-56} {1,4} {2,8:N0} bytes{3}' -f $entry.File, $entry.Status, $entry.Bytes, $(if ($entry.Failed) { '  (no response)' } else { '' }))
}
Write-Host "Recorded $($script:index.Count) exchanges into $target (raw: never commit)."

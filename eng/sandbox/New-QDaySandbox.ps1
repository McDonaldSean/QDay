# Copyright (c) Sean McDonald
# SPDX-License-Identifier: Apache-2.0

<#
.SYNOPSIS
Creates a small Azure sandbox (one resource group, five Key Vaults, a set of test certificates and
a few standalone test keys) used to validate the QDay scanner against real Azure responses.

.DESCRIPTION
Uses only the Azure CLI. The subscription is whatever "az account set" selected.
Creates, all tagged purpose=qday-sandbox and createdBy=qday-sandbox-script:
  - a resource group
  - kvqday<suffix>m : Azure RBAC vault holding the test certificates and the test keys (not created
                      with -MainVaultName)
  - kvqday<suffix>r : Azure RBAC vault, signed-in user gets no data-plane role (expect 403)
  - kvqday<suffix>p : vault access policy vault, signed-in user has no access policy (expect 403)
  - kvqday<suffix>f : Azure RBAC vault with the firewall set to Deny (data-plane calls are refused)
  - kvqday<suffix>n : Azure RBAC vault with public network access disabled. The signed-in user gets
                      "Key Vault Reader" on it, so the network setting is what refuses the call
Nothing else is created. Remove everything with Remove-QDaySandbox.ps1.

The main vault also gets seven standalone, software-protected test keys (key-rsa2048-wrap,
key-rsa3072-sign, key-rsa4096-all, key-ec-p256-sign, key-ec-p521-sign, key-ec-p256k-sign and
key-rsa2048-disabled), created with "az keyvault key create --protection software" and tagged like
everything else. Software keys have no monthly fee. HSM-protected keys and key rotation policies
are never created, because both cost money. A key that already exists is never created again (that
would add a version), also with -Force. A vault this script creates gives the signed-in identity
"Key Vault Crypto Officer" for this. For an existing main vault nothing is granted: a refused
create is reported as failed and the script goes on. Keys that back the test certificates are never
changed.

.PARAMETER ResourceGroupName
Resource group to create or reuse. Default qday-sandbox.

.PARAMETER MainVaultName
Use an existing Key Vault in the current subscription as the main vault instead of creating one.
The scripts do not create, tag, reconfigure or delete that vault and grant no roles on it: they only
import the test certificates and create the test keys (tagged purpose=qday-sandbox) and remove
exactly those again. The signed-in identity must already be able to import certificates there, and
needs a role such as Key Vault Crypto Officer to create the keys. A certificate or key that already
exists under one of the test names without the sandbox tag is never touched.

.PARAMETER Location
Azure region. Default eastus.

.PARAMETER Suffix
Six to eight lower-case letters or digits used in the vault names. When omitted, the value of the
resource group's "suffix" tag is reused if the group exists, otherwise a random one is generated.

.PARAMETER GenerateOnly
Generate the test certificates (PFX files plus manifest.json) into -OutputDirectory and stop.
Makes no Azure calls.

.PARAMETER OutputDirectory
Target folder for -GenerateOnly.

.PARAMETER Force
Import certificates again even if they already exist in the vault (adds new versions). Keys are
never created again.

.EXAMPLE
./New-QDaySandbox.ps1 -WhatIf

.EXAMPLE
./New-QDaySandbox.ps1 -MainVaultName my-existing-vault

.EXAMPLE
./New-QDaySandbox.ps1 -GenerateOnly -OutputDirectory ./certs
#>
#Requires -Version 7.4
using namespace System.Security.Cryptography
using namespace System.Security.Cryptography.X509Certificates
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateNotNullOrEmpty()]
    [string]$ResourceGroupName = 'qday-sandbox',

    [ValidatePattern('^[a-zA-Z][a-zA-Z0-9-]{1,22}[a-zA-Z0-9]$')]
    [string]$MainVaultName,

    [ValidateNotNullOrEmpty()]
    [string]$Location = 'eastus',

    [ValidatePattern('^[a-z0-9]{6,8}$')]
    [string]$Suffix,

    [switch]$GenerateOnly,

    [string]$OutputDirectory,

    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:SandboxTags = @('purpose=qday-sandbox', 'createdBy=qday-sandbox-script')
$script:LocalStatePath = Join-Path $PSScriptRoot '.sandbox.local.json'
$script:SignedInPrincipal = $null

# ----------------------------------------------------------------------------------------------
# Azure CLI helpers
# ----------------------------------------------------------------------------------------------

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

# ----------------------------------------------------------------------------------------------
# Certificate generation (local only, .NET types)
# ----------------------------------------------------------------------------------------------

function New-RandomPassword {
    $alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
    $chars = for ($i = 0; $i -lt 32; $i++) { $alphabet[[RandomNumberGenerator]::GetInt32($alphabet.Length)] }
    -join $chars
}

function New-SandboxCertificate {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][ValidateSet('rsa', 'ec')][string]$Kind,
        [int]$Size = 0,
        [string]$Curve,
        [Parameter(Mandatory)][string]$Hash,
        [Parameter(Mandatory)][DateTimeOffset]$NotBefore,
        [Parameter(Mandatory)][DateTimeOffset]$NotAfter,
        [switch]$CertificateAuthority,
        [X509Certificate2]$Issuer
    )

    $key = if ($Kind -eq 'rsa') {
        [RSA]::Create($Size)
    }
    else {
        [ECDsa]::Create([ECCurve]::CreateFromFriendlyName($Curve))
    }

    $subject = "CN=$Name.qday-sandbox.example, O=QDay Sandbox"
    $hashName = [HashAlgorithmName]::new($Hash)
    $request = if ($Kind -eq 'rsa') {
        [CertificateRequest]::new($subject, $key, $hashName, [RSASignaturePadding]::Pkcs1)
    }
    else {
        [CertificateRequest]::new($subject, $key, $hashName)
    }

    $request.CertificateExtensions.Add([X509BasicConstraintsExtension]::new([bool]$CertificateAuthority, $false, 0, $true))

    if ($CertificateAuthority) {
        $usage = [X509KeyUsageFlags]::KeyCertSign -bor [X509KeyUsageFlags]::CrlSign
    }
    elseif ($Kind -eq 'rsa') {
        $usage = [X509KeyUsageFlags]::DigitalSignature -bor [X509KeyUsageFlags]::KeyEncipherment
    }
    else {
        $usage = [X509KeyUsageFlags]::DigitalSignature
    }
    $request.CertificateExtensions.Add([X509KeyUsageExtension]::new($usage, $true))

    if (-not $CertificateAuthority) {
        $oids = [OidCollection]::new()
        [void]$oids.Add([Oid]::new('1.3.6.1.5.5.7.3.1', 'Server Authentication'))
        $request.CertificateExtensions.Add([X509EnhancedKeyUsageExtension]::new($oids, $false))
    }

    $san = [SubjectAlternativeNameBuilder]::new()
    $san.AddDnsName("$Name.qday-sandbox.example")
    $request.CertificateExtensions.Add($san.Build())
    $request.CertificateExtensions.Add([X509SubjectKeyIdentifierExtension]::new($request.PublicKey, $false))

    if ($null -ne $Issuer) {
        $serial = [byte[]]::new(16)
        [RandomNumberGenerator]::Fill($serial)
        $serial[0] = $serial[0] -band 0x7F
        $serial[0] = $serial[0] -bor 0x01
        # The issuer is RSA while the request may be EC, so use the signature-generator overload.
        # The hash comes from the request (SHA-384 for P-384).
        $issuerKey = [RSACertificateExtensions]::GetRSAPrivateKey($Issuer)
        $generator = [X509SignatureGenerator]::CreateForRSA($issuerKey, [RSASignaturePadding]::Pkcs1)
        $signed = $request.Create($Issuer.SubjectName, $generator, $NotBefore, $NotAfter, $serial)
        $certificate = if ($Kind -eq 'rsa') {
            [RSACertificateExtensions]::CopyWithPrivateKey($signed, $key)
        }
        else {
            [ECDsaCertificateExtensions]::CopyWithPrivateKey($signed, $key)
        }
        $signed.Dispose()
        return $certificate
    }

    return $request.CreateSelfSigned($NotBefore, $NotAfter)
}

function New-SandboxCertificateSet {
    # Generates every certificate of the matrix into $Directory and returns one record per name.
    param([Parameter(Mandatory)][string]$Directory)

    $today = [DateTimeOffset]::new([DateTime]::UtcNow.Date, [TimeSpan]::Zero)
    $yesterday = $today.AddDays(-1)
    # Key Vault refuses to import a certificate that has already expired ("X509 Certificate is already
    # expired"), so the "expired" one is imported with a few minutes left and expires in the vault.
    $soon = [DateTimeOffset]::FromUnixTimeSeconds([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()).AddMinutes(15)

    $matrix = @(
        @{ Name = 'rsa2048-leaf'; Kind = 'rsa'; Size = 2048; Hash = 'SHA256'; From = $yesterday; To = $yesterday.AddYears(1) }
        @{ Name = 'rsa3072-leaf'; Kind = 'rsa'; Size = 3072; Hash = 'SHA256'; From = $yesterday; To = $yesterday.AddYears(1) }
        @{ Name = 'rsa4096-leaf'; Kind = 'rsa'; Size = 4096; Hash = 'SHA256'; From = $yesterday; To = $yesterday.AddYears(1) }
        @{ Name = 'ec-p256-leaf'; Kind = 'ec'; Curve = 'nistP256'; PolicyCurve = 'P-256'; Hash = 'SHA256'; From = $yesterday; To = $yesterday.AddYears(1) }
        @{ Name = 'ec-p384-leaf'; Kind = 'ec'; Curve = 'nistP384'; PolicyCurve = 'P-384'; Hash = 'SHA384'; From = $yesterday; To = $yesterday.AddYears(1) }
        @{ Name = 'ec-p521-leaf'; Kind = 'ec'; Curve = 'nistP521'; PolicyCurve = 'P-521'; Hash = 'SHA512'; From = $yesterday; To = $yesterday.AddYears(1) }
        @{ Name = 'rsa2048-long'; Kind = 'rsa'; Size = 2048; Hash = 'SHA256'; From = $yesterday; To = $yesterday.AddYears(10) }
        @{ Name = 'rsa4096-root-ca'; Kind = 'rsa'; Size = 4096; Hash = 'SHA256'; From = $yesterday; To = $yesterday.AddYears(15); Ca = $true }
        @{ Name = 'ec-p384-issued'; Kind = 'ec'; Curve = 'nistP384'; PolicyCurve = 'P-384'; Hash = 'SHA384'; From = $yesterday; To = $yesterday.AddYears(1); IssuedBy = 'rsa4096-root-ca' }
        @{ Name = 'rsa2048-expired'; Kind = 'rsa'; Size = 2048; Hash = 'SHA256'; From = $today.AddYears(-1); To = $soon }
        @{ Name = 'rsa2048-disabled'; Kind = 'rsa'; Size = 2048; Hash = 'SHA256'; From = $yesterday; To = $yesterday.AddYears(1); Disabled = $true }
        @{ Name = 'rsa2048-rotated'; Kind = 'rsa'; Size = 2048; Hash = 'SHA256'; From = $yesterday; To = $yesterday.AddYears(1); Versions = 2 }
    )

    [void][System.IO.Directory]::CreateDirectory($Directory)
    $roots = @{}
    $records = [System.Collections.Generic.List[object]]::new()

    foreach ($spec in $matrix) {
        $versions = if ($spec.ContainsKey('Versions')) { [int]$spec.Versions } else { 1 }
        $isCa = $spec.ContainsKey('Ca') -and $spec.Ca
        $files = [System.Collections.Generic.List[string]]::new()
        $passwords = [System.Collections.Generic.List[string]]::new()

        for ($version = 1; $version -le $versions; $version++) {
            $parameters = @{
                Name      = $spec.Name
                Kind      = $spec.Kind
                Hash      = $spec.Hash
                NotBefore = $spec.From
                NotAfter  = $spec.To
            }
            if ($spec.Kind -eq 'rsa') { $parameters.Size = $spec.Size } else { $parameters.Curve = $spec.Curve }
            if ($isCa) { $parameters.CertificateAuthority = $true }
            if ($spec.ContainsKey('IssuedBy')) { $parameters.Issuer = $roots[$spec.IssuedBy] }

            $certificate = New-SandboxCertificate @parameters
            try {
                $password = New-RandomPassword
                $versionTag = if ($version -eq 1) { '' } else { ".v$version" }
                $path = Join-Path $Directory "$($spec.Name)$versionTag.pfx"
                [System.IO.File]::WriteAllBytes($path, $certificate.Export([X509ContentType]::Pfx, $password))
                $files.Add($path)
                $passwords.Add($password)
                if ($isCa) { $roots[$spec.Name] = $certificate; $certificate = $null }
            }
            finally {
                if ($null -ne $certificate) { $certificate.Dispose() }
            }
        }

        $records.Add([pscustomobject]@{
                Name        = $spec.Name
                Files       = $files.ToArray()
                Passwords   = $passwords.ToArray()
                KeyType     = if ($spec.Kind -eq 'rsa') { 'RSA' } else { 'EC' }
                KeySize     = if ($spec.Kind -eq 'rsa') { $spec.Size } else { $null }
                Curve       = if ($spec.Kind -eq 'ec') { $spec.PolicyCurve } else { $null }
                Hash        = $spec.Hash
                NotBefore   = $spec.From.UtcDateTime.ToString('o')
                NotAfter    = $spec.To.UtcDateTime.ToString('o')
                IsCa        = $isCa
                IssuedBy    = if ($spec.ContainsKey('IssuedBy')) { $spec.IssuedBy } else { $null }
                Disabled    = $spec.ContainsKey('Disabled') -and $spec.Disabled
                Versions    = $versions
                DnsName     = "$($spec.Name).qday-sandbox.example"
            })
    }

    foreach ($root in $roots.Values) { $root.Dispose() }
    return , $records.ToArray()
}

function Write-ImportPolicy {
    param([Parameter(Mandatory)]$Record, [Parameter(Mandatory)][string]$Path)

    $keyProperties = [ordered]@{
        keyType    = $Record.KeyType
        exportable = $true
        reuseKey   = $false
    }
    if ($Record.KeyType -eq 'RSA') { $keyProperties.keySize = $Record.KeySize } else { $keyProperties.curve = $Record.Curve }

    $policy = [ordered]@{
        keyProperties    = $keyProperties
        secretProperties = [ordered]@{ contentType = 'application/x-pkcs12' }
    }
    [System.IO.File]::WriteAllText($Path, ($policy | ConvertTo-Json -Depth 5))
}

# ----------------------------------------------------------------------------------------------
# -GenerateOnly: local certificates only, no Azure calls
# ----------------------------------------------------------------------------------------------

if ($GenerateOnly) {
    if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
        throw '-GenerateOnly needs -OutputDirectory.'
    }
    $target = [System.IO.Path]::GetFullPath($OutputDirectory)
    $records = New-SandboxCertificateSet -Directory $target
    $manifest = Join-Path $target 'manifest.json'
    [System.IO.File]::WriteAllText($manifest, (ConvertTo-Json -InputObject $records -Depth 6))
    Write-Host "Generated $($records.Count) certificate sets in $target"
    Write-Host 'manifest.json holds the throwaway PFX passwords; delete the folder when done.'
    return
}

if ($PSBoundParameters.ContainsKey('OutputDirectory')) {
    throw '-OutputDirectory is only used together with -GenerateOnly.'
}

# ----------------------------------------------------------------------------------------------
# Azure
# ----------------------------------------------------------------------------------------------

if ($null -eq (Get-Command az -ErrorAction SilentlyContinue)) {
    throw 'The Azure CLI (az) is not installed or not on PATH.'
}

$account = Invoke-Az -Arguments @('account', 'show') -AllowFailure
if ($account.ExitCode -ne 0 -or $null -eq $account.Data) {
    throw 'Not signed in to the Azure CLI. Run "az login", then "az account set" to pick the subscription.'
}
$subscriptionName = [string](Get-Prop $account.Data 'name')
$accountType = [string](Get-Prop $account.Data 'user', 'type')
$accountName = [string](Get-Prop $account.Data 'user', 'name')
Write-Host "Subscription: $subscriptionName"

# Resource group and suffix.
$group = Invoke-Az -Arguments @('group', 'show', '--name', $ResourceGroupName) -AllowFailure
$groupExists = ($group.ExitCode -eq 0 -and $null -ne $group.Data)
if ($groupExists -and [string](Get-Prop $group.Data 'tags', 'purpose') -ne 'qday-sandbox') {
    throw "Resource group '$ResourceGroupName' exists but is not tagged purpose=qday-sandbox. Choose another -ResourceGroupName."
}
$storedSuffix = if ($groupExists) { [string](Get-Prop $group.Data 'tags', 'suffix') } else { '' }

if ($PSBoundParameters.ContainsKey('Suffix')) {
    if ($storedSuffix -and $storedSuffix -ne $Suffix) {
        throw "Resource group '$ResourceGroupName' already carries suffix '$storedSuffix'. Omit -Suffix to reuse it."
    }
}
elseif ($storedSuffix -match '^[a-z0-9]{6,8}$') {
    $Suffix = $storedSuffix
}
else {
    $alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789'
    $Suffix = -join (1..7 | ForEach-Object { $alphabet[[RandomNumberGenerator]::GetInt32($alphabet.Length)] })
}

$useExistingMain = $PSBoundParameters.ContainsKey('MainVaultName')
$vaultNames = [ordered]@{
    main     = if ($useExistingMain) { $MainVaultName } else { "kvqday${Suffix}m" }
    rbac     = "kvqday${Suffix}r"
    policy   = "kvqday${Suffix}p"
    firewall = "kvqday${Suffix}f"
    private  = "kvqday${Suffix}n"
}
$isWhatIf = [bool]$WhatIfPreference

if (-not $groupExists) {
    [void](Invoke-AzWrite -Description "resource group $ResourceGroupName in $Location" -Arguments (
            @('group', 'create', '--name', $ResourceGroupName, '--location', $Location, '--tags') + $script:SandboxTags + "suffix=$Suffix"))
}
elseif ($storedSuffix -ne $Suffix) {
    [void](Invoke-AzWrite -Description "suffix tag on resource group $ResourceGroupName" -Arguments (
            @('group', 'update', '--name', $ResourceGroupName, '--set', "tags.suffix=$Suffix")))
}
Write-Host "Resource group: $ResourceGroupName ($Location), suffix $Suffix"

function Get-VaultOrNull {
    param([Parameter(Mandatory)][string]$Name)
    $result = Invoke-Az -Arguments @('keyvault', 'show', '--name', $Name, '--resource-group', $ResourceGroupName) -AllowFailure
    if ($result.ExitCode -eq 0) { return $result.Data }
    return $null
}

function New-SandboxVault {
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string[]]$ExtraArguments)

    $existing = Get-VaultOrNull -Name $Name
    if ($null -ne $existing) {
        Write-Host "Vault $Name already exists, reusing it."
        return [string](Get-Prop $existing 'id')
    }

    $arguments = @('keyvault', 'create', '--name', $Name, '--resource-group', $ResourceGroupName, '--location', $Location,
        '--sku', 'standard', '--retention-days', '7', '--tags') + $script:SandboxTags + $ExtraArguments
    $created = Invoke-AzWrite -Description "key vault $Name" -Arguments $arguments
    if ($null -eq $created) { return $null }
    Write-Host "Created vault $Name"
    return [string](Get-Prop $created.Data 'id')
}

# Vaults. Purge protection is left unset on purpose: it is irreversible and would block the purge.
if ($useExistingMain) {
    $existingMain = Invoke-Az -Arguments @('keyvault', 'show', '--name', $MainVaultName) -AllowFailure
    if ($existingMain.ExitCode -ne 0 -or $null -eq $existingMain.Data) {
        throw "Key Vault '$MainVaultName' was not found in this subscription."
    }
    $mainId = [string](Get-Prop $existingMain.Data 'id')
    Write-Host "Main vault: existing vault $MainVaultName. It is not created, changed or deleted; only test certificates and test keys are added to it."
}
else {
    $mainId = New-SandboxVault -Name $vaultNames.main -ExtraArguments @('--enable-rbac-authorization', 'true')
}
[void](New-SandboxVault -Name $vaultNames.rbac -ExtraArguments @('--enable-rbac-authorization', 'true'))
[void](New-SandboxVault -Name $vaultNames.policy -ExtraArguments @('--enable-rbac-authorization', 'false', '--no-self-perms'))
[void](New-SandboxVault -Name $vaultNames.firewall -ExtraArguments @('--enable-rbac-authorization', 'true', '--default-action', 'Deny', '--bypass', 'None'))
$privateId = New-SandboxVault -Name $vaultNames.private -ExtraArguments @('--enable-rbac-authorization', 'true', '--public-network-access', 'Disabled')

function Get-SignedInPrincipal {
    # The object ID and type of the signed-in identity, looked up once.
    if ($null -eq $script:SignedInPrincipal) {
        switch ($accountType) {
            'user' { $principal = Invoke-Az -Arguments @('ad', 'signed-in-user', 'show'); $principalType = 'User' }
            'servicePrincipal' { $principal = Invoke-Az -Arguments @('ad', 'sp', 'show', '--id', $accountName); $principalType = 'ServicePrincipal' }
            default { throw "Unsupported sign-in type '$accountType'. Sign in as a user or a service principal." }
        }
        $principalId = [string](Get-Prop $principal.Data 'id')
        if (-not $principalId) { throw 'Could not resolve the object id of the signed-in identity.' }
        $script:SignedInPrincipal = [pscustomobject]@{ Id = $principalId; Type = $principalType }
    }
    return $script:SignedInPrincipal
}

function Grant-SandboxVaultRole {
    # Gives the signed-in identity a role on one vault that this script created, unless it already has it there.
    param(
        [Parameter(Mandatory)][string]$VaultId,
        [Parameter(Mandatory)][string]$VaultName,
        [Parameter(Mandatory)][string]$RoleName
    )

    $principal = Get-SignedInPrincipal
    $assigned = Invoke-Az -Arguments @('role', 'assignment', 'list', '--assignee-object-id', $principal.Id, '--scope', $VaultId, '--role', $RoleName)
    if ($null -eq $assigned.Data -or @($assigned.Data).Count -eq 0) {
        [void](Invoke-Az -Arguments @('role', 'assignment', 'create', '--assignee-object-id', $principal.Id, '--assignee-principal-type', $principal.Type,
                '--role', $RoleName, '--scope', $VaultId))
        Write-Host "Granted '$RoleName' on $VaultName."
    }
    else {
        Write-Host "'$RoleName' already assigned on $VaultName."
    }
}

# The private vault. With a role in place, the network setting and not a missing role is what
# refuses the signed-in identity. Key Vault Reader cannot read secret values or private keys.
$privateRoleName = 'Key Vault Reader'
if ($isWhatIf) {
    Write-Host "What if: would grant '$privateRoleName' on $($vaultNames.private)."
}
else {
    Grant-SandboxVaultRole -VaultId $privateId -VaultName $vaultNames.private -RoleName $privateRoleName
}

# Data-plane access to the main vault. An existing vault is only checked. A vault this script
# created gets a role assignment for the signed-in identity, then a wait for it to take effect.
$roleWaitSeconds = $null
$keysListable = $false
if ($isWhatIf) {
    if ($useExistingMain) {
        Write-Host "What if: would check that certificates and keys can be listed in $MainVaultName."
    }
    else {
        Write-Host "What if: would grant 'Key Vault Certificates Officer' and 'Key Vault Crypto Officer' on $($vaultNames.main) and wait for them."
    }
}
elseif ($useExistingMain) {
    $probe = Invoke-Az -Arguments @('keyvault', 'certificate', 'list', '--vault-name', $MainVaultName) -AllowFailure
    if ($probe.ExitCode -ne 0) {
        throw "The signed-in identity cannot list certificates in '$MainVaultName'. Give it a role or access policy that can import certificates (for example Key Vault Certificates Officer), then run again."
    }
    Write-Host "Data-plane access to $MainVaultName works."
    # Nothing is granted on an existing vault. Without key access the test keys are reported as failed.
    $keyProbe = Invoke-Az -Arguments @('keyvault', 'key', 'list', '--vault-name', $MainVaultName) -AllowFailure
    $keysListable = ($keyProbe.ExitCode -eq 0)
    if (-not $keysListable) {
        Write-Warning "The signed-in identity cannot list keys in '$MainVaultName', so no test keys will be created there. Give it the role Key Vault Crypto Officer to get them."
    }
}
else {
    Grant-SandboxVaultRole -VaultId $mainId -VaultName $vaultNames.main -RoleName 'Key Vault Certificates Officer'
    Grant-SandboxVaultRole -VaultId $mainId -VaultName $vaultNames.main -RoleName 'Key Vault Crypto Officer'

    Write-Host 'Waiting for the role assignments to take effect (up to 5 minutes)...'
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $ready = $false
    while ($clock.Elapsed.TotalSeconds -lt 300) {
        $probe = Invoke-Az -Arguments @('keyvault', 'certificate', 'list', '--vault-name', $vaultNames.main) -AllowFailure
        if ($probe.ExitCode -eq 0) {
            $keyProbe = Invoke-Az -Arguments @('keyvault', 'key', 'list', '--vault-name', $vaultNames.main) -AllowFailure
            if ($keyProbe.ExitCode -eq 0) { $ready = $true; break }
            $probe = $keyProbe
        }
        Start-Sleep -Seconds 10
    }
    $roleWaitSeconds = [int]$clock.Elapsed.TotalSeconds
    if (-not $ready) { throw "The certificate or key list call on $($vaultNames.main) still fails after $roleWaitSeconds seconds. Last error: $($probe.Error)" }
    $keysListable = $true
    Write-Host "Data-plane access to $($vaultNames.main) works after $roleWaitSeconds seconds."
}

# Probe the vaults that are expected to refuse data-plane calls. A refusal is the expected result.
function Test-ExpectedDenied {
    # -PastMissingRole keeps trying while the refusal is the "no role" one, because a new role
    # assignment takes minutes to count. The refusal that is wanted there comes from the network setting.
    param([Parameter(Mandatory)][string]$VaultName, [switch]$PastMissingRole)
    $deadline = [DateTime]::UtcNow.AddSeconds($PastMissingRole ? 600 : 90)
    $missingRole = $false
    do {
        $probe = Invoke-Az -Arguments @('keyvault', 'certificate', 'list', '--vault-name', $VaultName) -AllowFailure
        if ($probe.ExitCode -eq 0) { return [pscustomobject]@{ Outcome = 'allowed-unexpectedly'; Detail = '' } }
        $missingRole = $probe.Error -match 'ForbiddenByRbac|Caller is not authorized'
        if ($probe.Error -match '403|Forbidden' -and -not ($PastMissingRole -and $missingRole)) {
            return [pscustomobject]@{ Outcome = 'denied-403'; Detail = '' }
        }
        Start-Sleep -Seconds 10
    } while ([DateTime]::UtcNow -lt $deadline)
    if ($missingRole) {
        return [pscustomobject]@{ Outcome = 'denied-403'; Detail = 'still refused for the missing role: the role assignment has not taken effect yet' }
    }
    $detail = if ($probe.Error.Length -gt 300) { $probe.Error.Substring(0, 300) } else { $probe.Error }
    return [pscustomobject]@{ Outcome = 'failed-other'; Detail = $detail }
}

$probes = [ordered]@{}
if (-not $isWhatIf) {
    foreach ($kind in 'rbac', 'policy', 'firewall', 'private') {
        if ($kind -eq 'private') { Write-Host 'Waiting for the role assignment on the private vault to take effect (up to 10 minutes)...' }
        $probes[$kind] = Test-ExpectedDenied -VaultName $vaultNames[$kind] -PastMissingRole:($kind -eq 'private')
        $note = if ($probes[$kind].Detail) { " ($($probes[$kind].Detail))" } else { '' }
        Write-Host "Probe $($vaultNames[$kind]) ($kind): $($probes[$kind].Outcome)$note (403 is the expected result)"
    }
}

# Certificates.
$results = [System.Collections.Generic.List[object]]::new()
$temporary = Join-Path ([System.IO.Path]::GetTempPath()) ("qday-sandbox-" + [guid]::NewGuid().ToString('N'))
try {
    if ($isWhatIf) {
        $names = 'rsa2048-leaf', 'rsa3072-leaf', 'rsa4096-leaf', 'ec-p256-leaf', 'ec-p384-leaf', 'ec-p521-leaf', 'rsa2048-long',
        'rsa4096-root-ca', 'ec-p384-issued', 'rsa2048-expired', 'rsa2048-disabled', 'rsa2048-rotated'
        foreach ($name in $names) { Write-Host "What if: would generate and import certificate $name into $($vaultNames.main)." }
    }
    else {
        $records = New-SandboxCertificateSet -Directory $temporary
        $listing = Invoke-Az -Arguments @('keyvault', 'certificate', 'list', '--vault-name', $vaultNames.main)

        # Name -> whether this script created it (it carries the sandbox tag).
        $existing = @{}
        foreach ($item in @($listing.Data)) {
            $itemName = [string](Get-Prop $item 'name')
            if (-not $itemName) { $itemName = ([string](Get-Prop $item 'id')).TrimEnd('/').Split('/')[-1] }
            if ($itemName) { $existing[$itemName] = ([string](Get-Prop $item 'tags', 'purpose') -eq 'qday-sandbox') }
        }

        foreach ($record in $records) {
            if ($existing.ContainsKey($record.Name)) {
                if (-not $existing[$record.Name]) {
                    $results.Add([pscustomobject]@{ Name = $record.Name; Outcome = 'skipped'; Detail = 'a certificate with this name exists and was not created by this script' })
                    continue
                }
                if (-not $Force) {
                    $results.Add([pscustomobject]@{ Name = $record.Name; Outcome = 'skipped'; Detail = 'already exists' })
                    continue
                }
            }
            try {
                $policyPath = Join-Path $temporary "$($record.Name).policy.json"
                Write-ImportPolicy -Record $record -Path $policyPath
                for ($i = 0; $i -lt $record.Files.Count; $i++) {
                    [void](Invoke-AzWrite -Description "import certificate $($record.Name)" -Arguments (@(
                                'keyvault', 'certificate', 'import', '--vault-name', $vaultNames.main, '--name', $record.Name,
                                '--file', $record.Files[$i], '--password', $record.Passwords[$i], '--policy', "@$policyPath",
                                '--tags') + $script:SandboxTags))
                }
                if ($record.Disabled) {
                    [void](Invoke-AzWrite -Description "disable certificate $($record.Name)" -Arguments @(
                            'keyvault', 'certificate', 'set-attributes', '--vault-name', $vaultNames.main, '--name', $record.Name, '--enabled', 'false'))
                }
                $results.Add([pscustomobject]@{ Name = $record.Name; Outcome = 'imported'; Detail = '' })
            }
            catch {
                $message = $_.Exception.Message
                if ($message.Length -gt 400) { $message = $message.Substring(0, 400) }
                $results.Add([pscustomobject]@{ Name = $record.Name; Outcome = 'failed'; Detail = $message })
                Write-Warning "Certificate $($record.Name): failed. Continuing."
            }
        }
    }
}
finally {
    if ([System.IO.Directory]::Exists($temporary)) {
        [System.IO.Directory]::Delete($temporary, $true)
    }
}

# Standalone test keys in the main vault. Software-protected only: no HSM keys, no rotation policy.
# The names start with "key-", so they cannot collide with the keys that back the test certificates.
$keyMatrix = @(
    @{ Name = 'key-rsa2048-wrap'; Kty = 'RSA'; Size = 2048; Ops = @('wrapKey', 'unwrapKey') }
    @{ Name = 'key-rsa3072-sign'; Kty = 'RSA'; Size = 3072; Ops = @('sign', 'verify') }
    @{ Name = 'key-rsa4096-all'; Kty = 'RSA'; Size = 4096 }
    @{ Name = 'key-ec-p256-sign'; Kty = 'EC'; Curve = 'P-256'; Ops = @('sign', 'verify') }
    @{ Name = 'key-ec-p521-sign'; Kty = 'EC'; Curve = 'P-521'; Ops = @('sign', 'verify') }
    @{ Name = 'key-ec-p256k-sign'; Kty = 'EC'; Curve = 'P-256K'; Ops = @('sign', 'verify') }
    @{ Name = 'key-rsa2048-disabled'; Kty = 'RSA'; Size = 2048; Ops = @('wrapKey', 'unwrapKey'); Disabled = $true }
)

$keyResults = [System.Collections.Generic.List[object]]::new()
if ($isWhatIf) {
    foreach ($spec in $keyMatrix) {
        $shape = if ($spec.Kty -eq 'RSA') { "RSA $($spec.Size)" } else { "EC $($spec.Curve)" }
        $disabledNote = if ($spec.ContainsKey('Disabled') -and $spec.Disabled) { ', disabled' } else { '' }
        Write-Host "What if: would create key $($spec.Name) ($shape, software-protected$disabledNote) in $($vaultNames.main)."
    }
}
else {
    $keyListing = if ($keysListable) { Invoke-Az -Arguments @('keyvault', 'key', 'list', '--vault-name', $vaultNames.main) -AllowFailure } else { $null }
    if ($null -eq $keyListing -or $keyListing.ExitCode -ne 0) {
        # Without a listing nothing is created: a key that already exists would get a new version.
        foreach ($spec in $keyMatrix) {
            $keyResults.Add([pscustomobject]@{ Name = $spec.Name; Outcome = 'failed'; Detail = 'keys cannot be listed; give the signed-in identity the role Key Vault Crypto Officer on the vault' })
        }
    }
    else {
        # Name -> whether this script created it (it carries the sandbox tag). Keys that back a certificate
        # (managed) are never counted as ours.
        $existingKeys = @{}
        foreach ($item in @($keyListing.Data)) {
            $itemName = [string](Get-Prop $item 'name')
            if (-not $itemName) { $itemName = ([string](Get-Prop $item 'kid')).TrimEnd('/').Split('/')[-1] }
            if ($itemName) {
                $existingKeys[$itemName] = ([string](Get-Prop $item 'tags', 'purpose') -eq 'qday-sandbox') -and ((Get-Prop $item 'managed') -ne $true)
            }
        }

        foreach ($spec in $keyMatrix) {
            if ($existingKeys.ContainsKey($spec.Name)) {
                $detail = if ($existingKeys[$spec.Name]) { 'already exists' } else { 'a key with this name exists and was not created by this script' }
                $keyResults.Add([pscustomobject]@{ Name = $spec.Name; Outcome = 'skipped'; Detail = $detail })
                continue
            }

            $arguments = @('keyvault', 'key', 'create', '--vault-name', $vaultNames.main, '--name', $spec.Name, '--kty', $spec.Kty)
            if ($spec.Kty -eq 'RSA') { $arguments += @('--size', [string]$spec.Size) } else { $arguments += @('--curve', $spec.Curve) }
            if ($spec.ContainsKey('Ops')) { $arguments += @('--ops') + $spec.Ops }
            $arguments += @('--protection', 'software')
            if ($spec.ContainsKey('Disabled') -and $spec.Disabled) { $arguments += @('--disabled', 'true') }
            $arguments += @('--tags') + $script:SandboxTags

            try {
                [void](Invoke-AzWrite -Description "create key $($spec.Name)" -Arguments $arguments)
                $keyResults.Add([pscustomobject]@{ Name = $spec.Name; Outcome = 'created'; Detail = '' })
            }
            catch {
                $message = $_.Exception.Message
                if ($message.Length -gt 400) { $message = $message.Substring(0, 400) }
                if ($message -match 'Forbidden|403|not authorized|AccessDenied') {
                    $message += ' | Give the signed-in identity the role Key Vault Crypto Officer on the vault.'
                }
                $keyResults.Add([pscustomobject]@{ Name = $spec.Name; Outcome = 'failed'; Detail = $message })
                Write-Warning "Key $($spec.Name): failed. Continuing."
            }
        }
    }
}

# Summary and local state file.
Write-Host ''
Write-Host "Resource group : $ResourceGroupName"
foreach ($kind in $vaultNames.Keys) { Write-Host ("Vault {0,-8}: {1}" -f $kind, $vaultNames[$kind]) }
foreach ($item in $results) {
    $line = "Certificate {0,-18} {1}" -f $item.Name, $item.Outcome
    if ($item.Detail) { $line += " ($($item.Detail))" }
    Write-Host $line
}
foreach ($item in $keyResults) {
    $line = "Key         {0,-22} {1}" -f $item.Name, $item.Outcome
    if ($item.Detail) { $line += " ($($item.Detail))" }
    Write-Host $line
}

if (-not $isWhatIf) {
    $state = [ordered]@{
        resourceGroup           = $ResourceGroupName
        location                = $Location
        suffix                  = $Suffix
        subscriptionName        = $subscriptionName
        createdUtc              = [DateTime]::UtcNow.ToString('o')
        roleAssignmentWaitSecs  = $roleWaitSeconds
        existingMainVault       = if ($useExistingMain) { $MainVaultName } else { $null }
        vaults                  = [ordered]@{
            main     = [ordered]@{ name = $vaultNames.main; uri = "https://$($vaultNames.main).vault.azure.net/"; expected = 'readable by the signed-in user' }
            rbac     = [ordered]@{ name = $vaultNames.rbac; uri = "https://$($vaultNames.rbac).vault.azure.net/"; permissionModel = 'rbac'; expected = '403, no data-plane role' }
            policy   = [ordered]@{ name = $vaultNames.policy; uri = "https://$($vaultNames.policy).vault.azure.net/"; permissionModel = 'accessPolicy'; expected = '403, no access policy' }
            firewall = [ordered]@{ name = $vaultNames.firewall; uri = "https://$($vaultNames.firewall).vault.azure.net/"; permissionModel = 'rbac'; expected = 'refused by the firewall' }
            private  = [ordered]@{ name = $vaultNames.private; uri = "https://$($vaultNames.private).vault.azure.net/"; permissionModel = 'rbac'; expected = 'refused although the signed-in user has a role, public network access is disabled' }
        }
        probes                  = [ordered]@{}
        certificates            = @($results | ForEach-Object { [ordered]@{ name = $_.Name; outcome = $_.Outcome; detail = $_.Detail } })
        keys                    = @($keyResults | ForEach-Object { [ordered]@{ name = $_.Name; outcome = $_.Outcome; detail = $_.Detail } })
    }
    foreach ($kind in $probes.Keys) {
        $state.probes[$kind] = [ordered]@{ outcome = $probes[$kind].Outcome; detail = $probes[$kind].Detail }
    }
    [System.IO.File]::WriteAllText($script:LocalStatePath, (ConvertTo-Json -InputObject $state -Depth 6))
    Write-Host "State written to $($script:LocalStatePath) (never commit it)."
}
else {
    Write-Host 'What if: nothing was created and no state file was written.'
}

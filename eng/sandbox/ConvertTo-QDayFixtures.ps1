# Copyright (c) Sean McDonald
# SPDX-License-Identifier: Apache-2.0

<#
.SYNOPSIS
Turns raw responses recorded by Save-QDaySandboxResponses.ps1 into sanitized test fixtures.

.DESCRIPTION
Reads every recording, replaces everything that identifies the real subscription with fixed fake
values, keeps only a short allowlist of response headers, and writes one fixture file per exchange.
It makes no network or Azure calls.

Replaced: the subscription ID, tenant ID, caller object and application IDs and every other GUID;
vault and resource group names; certificate version IDs; subscription and tenant display names and
domains; the client IP address; paging tokens.

In the key responses (kv-*-keys-get-*) no recorded key material is kept either, although it is only
the public part of throwaway keys. The RSA modulus "n" is replaced by the modulus of an RSA key of the
same size that this script generates locally, "x" and "y" of an EC key by the public point of a key of
the same curve generated locally (when the platform cannot create the curve,
by random bytes of the same length, with a warning), all as base64url without padding like
the original. "e" and everything else stay. Key versions in a "kid" are replaced like certificate
versions. The generated values differ from run to run, so a second run changes those values again.

Before anything is written, the result is checked for leftovers: a real identifier, an unknown GUID,
an IP address, a tenant domain, an e-mail address, a token. If the check fails, nothing is written.

.PARAMETER RecordingDirectory
Folder with the raw recordings.

.PARAMETER StatePath
The state file written by New-QDaySandbox.ps1. Default: .sandbox.local.json next to this script.

.PARAMETER OutputDirectory
Where the fixtures go. Default: tests/fixtures/azure in this repository.

.EXAMPLE
./ConvertTo-QDayFixtures.ps1 -RecordingDirectory ../../recordings/2026-12-10
#>
#Requires -Version 7.4
using namespace System.Security.Cryptography
using namespace System.Text.Json
using namespace System.Text.Json.Nodes
using namespace System.Text.RegularExpressions
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RecordingDirectory,
    [string]$StatePath = (Join-Path $PSScriptRoot '.sandbox.local.json'),
    [string]$OutputDirectory = (Join-Path $PSScriptRoot '../../tests/fixtures/azure')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Fake values. The fixture safety test in tests/QDay.Azure.Tests allows exactly these.
$fakeSubscription = '11111111-1111-1111-1111-111111111111'
$fakeTenant = '22222222-2222-2222-2222-222222222222'
$fakeObject = '33333333-3333-3333-3333-333333333333'
$fakeApplication = '44444444-4444-4444-4444-444444444444'
$fakeAddress = '203.0.113.10'                    # TEST-NET-3, reserved for documentation
$fakeDomain = 'qdayfixture.onmicrosoft.com'
$missingSubscription = '00000000-0000-0000-0000-00000000dead'     # the made-up ID the recorder asks for
$keptHeaders = 'Content-Type', 'WWW-Authenticate', 'Retry-After', 'x-ms-user-quota-remaining', 'x-ms-user-quota-resets-after'
$guidPattern = '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'

if (-not [System.IO.Directory]::Exists($RecordingDirectory)) { throw "Recording folder '$RecordingDirectory' not found." }
if (-not [System.IO.File]::Exists($StatePath)) { throw "State file '$StatePath' not found." }

# A JSON object or array must never travel through the PowerShell pipeline: it would be taken apart
# into its members. So nodes are only assigned, indexed and passed as arguments here, and functions
# change them in place instead of returning them.

function Get-Text {
    # The string value of a property, or '' when it is missing, null or not a string.
    param($Node, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Node -or $Node -isnot [JsonObject]) { return '' }
    $value = $Node[$Name]
    if ($null -eq $value -or $value -isnot [JsonValue] -or $value.GetValueKind() -ne [JsonValueKind]::String) { return '' }
    return $value.GetValue[string]()
}

function Set-Text {
    # Replaces a property that exists; never adds one.
    param($Node, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Value)
    if ($null -ne $Node -and $Node -is [JsonObject] -and $Node.ContainsKey($Name)) { $Node[$Name] = [JsonValue]::Create($Value) }
}

function Remove-OtherProperties {
    # Keeps only the named properties, so a field nobody looked at cannot slip through.
    param($Node, [Parameter(Mandatory)][string[]]$Keep)
    if ($null -eq $Node -or $Node -isnot [JsonObject]) { return }
    $remove = [System.Collections.Generic.List[string]]::new()
    foreach ($pair in $Node) { if ($Keep -cnotcontains $pair.Key) { $remove.Add($pair.Key) } }
    foreach ($name in $remove) { [void]$Node.Remove($name) }
}

# ---- Read the recordings ---------------------------------------------------------------------------
$state = [JsonNode]::Parse([System.IO.File]::ReadAllText($StatePath)).AsObject()
$records = [System.Collections.Generic.List[JsonObject]]::new()
$recordByName = @{}
foreach ($file in (Get-ChildItem -LiteralPath $RecordingDirectory -Filter '*.json' | Sort-Object Name)) {
    $record = [JsonNode]::Parse([System.IO.File]::ReadAllText($file.FullName)).AsObject()
    $recordName = Get-Text $record 'name'
    if (-not $recordName) { throw "Recording '$($file.Name)' has no name." }
    if ($recordByName.ContainsKey($recordName)) { throw "Two recordings are named '$recordName'." }
    $records.Add($record)
    $recordByName[$recordName] = $record
}
if ($records.Count -eq 0) { throw "No recordings in '$RecordingDirectory'." }
foreach ($required in 'arm-subscription', 'arm-tenants', 'graph-vaults-all') {
    if (-not $recordByName.ContainsKey($required)) { throw "The recordings do not contain '$required'." }
}

# ---- What is real, and what replaces it --------------------------------------------------------------
$subscriptionBody = [JsonNode]::Parse((Get-Text $recordByName['arm-subscription']['response'] 'body'))
$realSubscription = Get-Text $subscriptionBody 'subscriptionId'
$realTenant = Get-Text $subscriptionBody 'tenantId'
if ($realSubscription -notmatch "^$guidPattern$" -or $realTenant -notmatch "^$guidPattern$") {
    throw 'Could not read the subscription and tenant IDs from the arm-subscription recording.'
}

$rawBuilder = [System.Text.StringBuilder]::new()
foreach ($record in $records) { [void]$rawBuilder.AppendLine($record.ToJsonString()) }
$rawText = $rawBuilder.ToString()
$realObjects = @([regex]::Matches($rawText, "oid=($guidPattern)") | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() } | Sort-Object -Unique)
$realApplications = @([regex]::Matches($rawText, "appid=($guidPattern)") | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() } | Sort-Object -Unique)
$realAddresses = @([regex]::Matches($rawText, '(?:Client address: |addr=)([0-9a-fA-F:.]{7,})') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)

$suffix = Get-Text $state 'suffix'
$vaults = $state['vaults']
$mainVault = Get-Text $vaults['main'] 'name'
$names = [ordered]@{}                               # real vault name -> fake vault name
$names["kvqday${suffix}zz"] = 'kv-qday-missing'    # the name the recorder uses for a vault that does not exist
foreach ($kind in 'rbac', 'policy', 'firewall', 'private') {
    $realName = Get-Text $vaults[$kind] 'name'      # '' for a sandbox created before this kind of vault was added
    if ($realName) { $names[$realName] = "kv-qday-$kind" }
}
if (-not $mainVault -or $names.Count -lt 2) { throw 'The state file does not name the sandbox vaults.' }
$names[$mainVault] = 'kv-qday-main'

# Resource groups: the group of the main vault (read from the Resource Graph rows) and the sandbox group.
$groups = [ordered]@{}
$graphBody = [JsonNode]::Parse((Get-Text $recordByName['graph-vaults-all']['response'] 'body'))
foreach ($row in $graphBody['data'].AsArray()) {
    if ((Get-Text $row 'name') -eq $mainVault) { $groups[(Get-Text $row 'resourceGroup')] = 'rg-qday-main' }
}
$sandboxGroup = Get-Text $state 'resourceGroup'
if ($sandboxGroup -and -not $groups.Contains($sandboxGroup)) { $groups[$sandboxGroup] = 'rg-qday-sandbox' }

# Names and domains that only the leftover check needs: they are removed by rebuilding the objects that hold them.
$realLabels = [System.Collections.Generic.List[string]]::new()
$realLabels.Add((Get-Text $state 'subscriptionName'))
$tenantsBody = [JsonNode]::Parse((Get-Text $recordByName['arm-tenants']['response'] 'body'))
foreach ($tenant in $tenantsBody['value'].AsArray()) {
    $realLabels.Add((Get-Text $tenant 'displayName'))
    $realLabels.Add((Get-Text $tenant 'defaultDomain'))
    $tenantDomains = $tenant['domains']
    if ($null -ne $tenantDomains) { foreach ($domain in $tenantDomains.AsArray()) { $realLabels.Add($domain.GetValue[string]()) } }
}

# The public key material of the recorded keys (n, x, y): it is replaced below and must not survive.
$realKeyMaterial = [System.Collections.Generic.List[string]]::new()
foreach ($record in $records) {
    if ((Get-Text $record 'name') -notmatch '^kv-.+-keys-get-') { continue }
    $keyBody = $null
    try { $keyBody = [JsonNode]::Parse((Get-Text $record['response'] 'body')) } catch { $keyBody = $null }
    if ($null -eq $keyBody -or $keyBody -isnot [JsonObject]) { continue }
    $keyObject = $keyBody['key']
    foreach ($field in 'n', 'x', 'y') {
        $value = Get-Text $keyObject $field
        if ($value) { $realKeyMaterial.Add($value) }
    }
}

$guidMap = @{}
$guidMap[$realSubscription.ToLowerInvariant()] = $fakeSubscription
$guidMap[$realTenant.ToLowerInvariant()] = $fakeTenant
foreach ($id in $realObjects) { if (-not $guidMap.ContainsKey($id)) { $guidMap[$id] = $fakeObject } }
foreach ($id in $realApplications) { if (-not $guidMap.ContainsKey($id)) { $guidMap[$id] = $fakeApplication } }
$fixedGuidCount = $guidMap.Count
$versionMap = @{}
$tokenMap = @{}

function Get-FakeToken {
    param([Parameter(Mandatory)][string]$Real, [Parameter(Mandatory)][string]$Kind)
    $key = "$Kind $Real"
    if (-not $tokenMap.ContainsKey($key)) {
        $number = @($tokenMap.Keys | Where-Object { $_.StartsWith("$Kind ", [StringComparison]::Ordinal) }).Count + 1
        $tokenMap[$key] = "fixture-skiptoken-$Kind-$number"
    }
    return $tokenMap[$key]
}

$guidEvaluator = [MatchEvaluator] {
    param($match)
    $key = $match.Value.ToLowerInvariant()
    if ($key -eq $missingSubscription) { return $key }
    if (-not $guidMap.ContainsKey($key)) { $guidMap[$key] = '00000000-0000-0000-0000-{0:x12}' -f ($guidMap.Count - $fixedGuidCount + 1) }
    return $guidMap[$key]
}
$versionEvaluator = [MatchEvaluator] {
    param($match)
    $key = $match.Value.ToLowerInvariant()
    if (-not $versionMap.ContainsKey($key)) { $versionMap[$key] = '{0:x32}' -f ($versionMap.Count + 1) }
    return $versionMap[$key]
}
$tokenEvaluator = [MatchEvaluator] { param($match) Get-FakeToken -Real $match.Value -Kind 'kv' }

function Protect-Text {
    # Replaces every real identifier in one piece of text.
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }

    foreach ($real in $names.Keys) {
        $Text = [regex]::Replace($Text, [regex]::Escape($real), [string]$names[$real], [RegexOptions]::IgnoreCase)
    }
    foreach ($real in $groups.Keys) {
        # Only where it is a resource group: inside a resource ID.
        $Text = [regex]::Replace($Text, "(?<=/resourceGroups/)$([regex]::Escape($real))(?![\w.()-])", [string]$groups[$real], [RegexOptions]::IgnoreCase)
    }
    $Text = [regex]::Replace($Text, $guidPattern, $guidEvaluator)
    # Certificate, key and secret version IDs.
    $Text = [regex]::Replace($Text, '(?<=/(?:certificates|keys|secrets)/[0-9A-Za-z-]+/)[0-9a-fA-F]{32}(?![0-9A-Za-z])', $versionEvaluator)
    # The firewall refusal names the caller's address; the access-policy refusal counts the caller's groups.
    $Text = [regex]::Replace($Text, '(?<=Client address: )[0-9a-fA-F:.]+', $fakeAddress)
    $Text = [regex]::Replace($Text, '(?<=numgroups=)\d+', '1')
    # Paging tokens are opaque and may encode real identifiers.
    $Text = [regex]::Replace($Text, '(?<=[?&](?:\$|%24)skiptoken=)[^&\s"]+', $tokenEvaluator, [RegexOptions]::IgnoreCase)
    return $Text
}

function Protect-Value {
    # The sanitized form of one string, given the name of the property that holds it.
    param([AllowEmptyString()][string]$Text, [AllowEmptyString()][string]$PropertyName)
    if ($PropertyName -ieq 'resourceGroup' -and $groups.Contains($Text)) { return [string]$groups[$Text] }
    if ($PropertyName -ceq '$skipToken' -and $Text) { return Get-FakeToken -Real $Text -Kind 'graph' }
    return Protect-Text $Text
}

function Protect-Node {
    # Sanitizes every string in a JSON tree, in place.
    param($Node)
    if ($null -eq $Node) { return }
    if ($Node -is [JsonObject]) {
        $propertyNames = [System.Collections.Generic.List[string]]::new()
        foreach ($pair in $Node) { $propertyNames.Add($pair.Key) }
        foreach ($propertyName in $propertyNames) {
            $child = $Node[$propertyName]
            if ($null -eq $child) { continue }
            if ($child -is [JsonValue]) {
                if ($child.GetValueKind() -eq [JsonValueKind]::String) {
                    $before = $child.GetValue[string]()
                    $after = Protect-Value -Text $before -PropertyName $propertyName
                    if ($after -cne $before) { $Node[$propertyName] = [JsonValue]::Create($after) }
                }
            }
            else { Protect-Node $child }
        }
    }
    elseif ($Node -is [JsonArray]) {
        for ($i = 0; $i -lt $Node.Count; $i++) {
            $child = $Node[$i]
            if ($null -eq $child) { continue }
            if ($child -is [JsonValue]) {
                if ($child.GetValueKind() -eq [JsonValueKind]::String) {
                    $before = $child.GetValue[string]()
                    $after = Protect-Text $before
                    if ($after -cne $before) { $Node[$i] = [JsonValue]::Create($after) }
                }
            }
            else { Protect-Node $child }
        }
    }
}

function Edit-Subscription {
    # The display name and the offer details say something about the owner: replace them with fixed values.
    param($Node)
    if ($null -eq $Node -or $Node -isnot [JsonObject]) { return }
    Remove-OtherProperties $Node @('id', 'authorizationSource', 'managedByTenants', 'subscriptionId', 'tenantId', 'displayName', 'state', 'subscriptionPolicies')
    Set-Text $Node 'displayName' 'QDay Fixture Subscription'
    Set-Text $Node 'authorizationSource' 'RoleBased'
    if ($Node.ContainsKey('managedByTenants')) { $Node['managedByTenants'] = [JsonNode]::Parse('[]') }
    $policies = $Node['subscriptionPolicies']
    if ($null -ne $policies) {
        Remove-OtherProperties $policies @('locationPlacementId', 'quotaId', 'spendingLimit')
        Set-Text $policies 'locationPlacementId' 'Public_2014-09-01'
        Set-Text $policies 'quotaId' 'PayAsYouGo_2014-09-01'
        Set-Text $policies 'spendingLimit' 'Off'
    }
}

function Edit-Tenants {
    # Keeps only the home tenant, with a made-up name and domain.
    param($Body)
    $kept = [System.Collections.Generic.List[string]]::new()
    foreach ($item in $Body['value'].AsArray()) {
        if ((Get-Text $item 'tenantId') -ne $fakeTenant) { continue }
        $clone = [JsonNode]::Parse($item.ToJsonString()).AsObject()
        Remove-OtherProperties $clone @('id', 'tenantId', 'countryCode', 'displayName', 'domains', 'tenantCategory', 'defaultDomain', 'tenantType')
        Set-Text $clone 'displayName' 'QDay Fixture Tenant'
        Set-Text $clone 'defaultDomain' $fakeDomain
        Set-Text $clone 'countryCode' 'US'
        if ($clone.ContainsKey('domains')) { $clone['domains'] = [JsonNode]::Parse((ConvertTo-Json -InputObject @($fakeDomain) -Compress)) }
        $kept.Add($clone.ToJsonString())
    }
    $Body['value'] = [JsonNode]::Parse('[' + ($kept -join ',') + ']')
}

function ConvertTo-Base64Url {
    # Base64url without padding, the form of JSON Web Key values.
    param([Parameter(Mandatory)][byte[]]$Bytes)
    return [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function ConvertFrom-Base64Url {
    param([Parameter(Mandatory)][string]$Text)
    $standard = $Text.Replace('-', '+').Replace('_', '/')
    switch ($standard.Length % 4) { 2 { $standard += '==' } 3 { $standard += '=' } }
    return , [Convert]::FromBase64String($standard)
}

$script:keyEdits = 0
$script:warnedCurves = [System.Collections.Generic.HashSet[string]]::new()

function Get-FakePoint {
    # x and y of the public point of a key of the same curve, generated here. Falls back to random
    # bytes of the original length when the platform cannot create the curve or the length differs.
    param([Parameter(Mandatory)][string]$Curve, [Parameter(Mandatory)][int]$Length)
    $x = $null; $y = $null
    $ecCurve = $null
    switch ($Curve) {
        'P-256' { $ecCurve = [ECCurve]::CreateFromFriendlyName('nistP256') }
        'P-384' { $ecCurve = [ECCurve]::CreateFromFriendlyName('nistP384') }
        'P-521' { $ecCurve = [ECCurve]::CreateFromFriendlyName('nistP521') }
        'P-256K' { $ecCurve = [ECCurve]::CreateFromFriendlyName('secp256k1') }
    }
    if ($null -ne $ecCurve) {
        try {
            $ec = [ECDsa]::Create($ecCurve)
            try {
                $point = $ec.ExportParameters($false).Q
                if ($point.X.Length -eq $Length -and $point.Y.Length -eq $Length) { $x = $point.X; $y = $point.Y }
            }
            finally { $ec.Dispose() }
        }
        catch { $x = $null; $y = $null }
    }
    if ($null -eq $x) {
        if ($script:warnedCurves.Add($Curve)) { Write-Warning "This platform cannot create the curve ${Curve}: random bytes replace x and y of those keys (not a point on the curve)." }
        $x = [byte[]]::new($Length); [RandomNumberGenerator]::Fill($x)
        $y = [byte[]]::new($Length); [RandomNumberGenerator]::Fill($y)
    }
    return [pscustomobject]@{ X = $x; Y = $y }
}

function Edit-Key {
    # Replaces the key material of a key response: n of an RSA key, x and y of an EC key.
    param($Body)
    if ($null -eq $Body -or $Body -isnot [JsonObject]) { return }
    $key = $Body['key']
    if ($null -eq $key -or $key -isnot [JsonObject]) { return }

    # The service returns only the public part. Should anything private be there, it goes.
    foreach ($private in 'd', 'p', 'q', 'dp', 'dq', 'qi', 'k', 'key_hsm') { [void]$key.Remove($private) }

    $type = Get-Text $key 'kty'
    if ($type.StartsWith('RSA', [StringComparison]::Ordinal) -and $key.ContainsKey('n')) {
        $original = ConvertFrom-Base64Url (Get-Text $key 'n')
        $skip = 0
        while ($skip -lt $original.Length - 1 -and $original[$skip] -eq 0) { $skip++ }
        $rsa = [RSA]::Create(($original.Length - $skip) * 8)
        try { Set-Text $key 'n' (ConvertTo-Base64Url $rsa.ExportParameters($false).Modulus) }
        finally { $rsa.Dispose() }
        $script:keyEdits++
    }
    elseif ($type.StartsWith('EC', [StringComparison]::Ordinal) -and $key.ContainsKey('x') -and $key.ContainsKey('y')) {
        $length = (ConvertFrom-Base64Url (Get-Text $key 'x')).Length
        $point = Get-FakePoint -Curve (Get-Text $key 'crv') -Length $length
        Set-Text $key 'x' (ConvertTo-Base64Url $point.X)
        Set-Text $key 'y' (ConvertTo-Base64Url $point.Y)
        $script:keyEdits++
    }
}

$writeOptions = [JsonSerializerOptions]::new()
$writeOptions.WriteIndented = $true
$writeOptions.NewLine = "`n"
$writeOptions.Encoder = [System.Text.Encodings.Web.JavaScriptEncoder]::UnsafeRelaxedJsonEscaping

# ---- Convert -------------------------------------------------------------------------------------------
$fixtures = [ordered]@{}
foreach ($record in $records) {
    $name = Get-Text $record 'name'
    $request = $record['request']
    $response = $record['response']
    $failure = Get-Text $record 'failure'

    $fixture = [JsonNode]::Parse('{}').AsObject()
    $fixture['name'] = [JsonValue]::Create($name)

    $fixtureRequest = [JsonNode]::Parse('{}').AsObject()
    $fixtureRequest['method'] = [JsonValue]::Create((Get-Text $request 'method'))
    $fixtureRequest['url'] = [JsonValue]::Create((Protect-Text (Get-Text $request 'url')))
    $fixtureRequest['authenticated'] = [JsonValue]::Create([bool]$request['authenticated'].GetValue[bool]())
    $requestText = Get-Text $request 'body'
    if ($requestText) {
        $requestBody = [JsonNode]::Parse($requestText)
        Protect-Node $requestBody
        $fixtureRequest['body'] = $requestBody
    }
    $fixture['request'] = $fixtureRequest

    if ($failure) {
        # There was no HTTP response. Keep the kind of failure, not the platform's message.
        $kind = if ($failure -match 'No such host|Name or service not known|nodename nor servname') { 'NameResolutionError' } else { 'ConnectionError' }
        $fixture['failure'] = [JsonValue]::Create($kind)
    }
    else {
        $fixtureResponse = [JsonNode]::Parse('{}').AsObject()
        $fixtureResponse['status'] = [JsonValue]::Create([int]$response['status'].GetValue[int]())

        $headers = [JsonNode]::Parse('{}').AsObject()
        $recordedHeaders = $response['headers']
        if ($null -ne $recordedHeaders) {
            foreach ($header in $keptHeaders) {
                foreach ($pair in $recordedHeaders.AsObject()) {
                    if ($pair.Key -ieq $header) { $headers[$header] = [JsonValue]::Create((Protect-Text ($pair.Value.GetValue[string]()))) }
                }
            }
        }
        $fixtureResponse['headers'] = $headers

        $bodyText = Get-Text $response 'body'
        if ($bodyText) {
            $body = $null
            try { $body = [JsonNode]::Parse($bodyText) } catch { $body = $null }
            if ($null -eq $body) {
                $fixtureResponse['bodyText'] = [JsonValue]::Create((Protect-Text $bodyText))
            }
            else {
                Protect-Node $body
                switch -Regex ($name) {
                    '^arm-subscriptions$' { foreach ($item in $body['value'].AsArray()) { Edit-Subscription $item } }
                    '^arm-subscription$' { Edit-Subscription $body }
                    '^arm-tenants$' { Edit-Tenants $body }
                    '^kv-.+-keys-get-' { Edit-Key $body }
                    '^graph-subscriptions' {
                        # Rows are subscriptions; an error response has no rows.
                        $rows = $body['data']
                        if ($null -ne $rows) { foreach ($item in $rows.AsArray()) { Set-Text $item 'name' 'QDay Fixture Subscription' } }
                    }
                }
                $fixtureResponse['body'] = $body
            }
        }
        $fixture['response'] = $fixtureResponse
    }

    $fixtures[$name] = $fixture.ToJsonString($writeOptions) + "`n"
}

# ---- Refuse to write anything that still looks real ---------------------------------------------------
$allowedGuids = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($value in $guidMap.Values) { [void]$allowedGuids.Add($value) }
[void]$allowedGuids.Add($missingSubscription)

$realValues = [System.Collections.Generic.List[string]]::new()
foreach ($value in @($realSubscription, $realTenant) + $realObjects + $realApplications + $realAddresses + @($names.Keys) + @($versionMap.Keys) + @($realLabels) + @($realKeyMaterial)) {
    if ($value -and $value.Length -ge 4 -and -not $realValues.Contains($value)) { $realValues.Add($value) }
}
foreach ($real in $groups.Keys) {
    # A group name that is part of its own replacement (the default sandbox group) cannot be searched for.
    if (([string]$groups[$real]).IndexOf($real, [StringComparison]::OrdinalIgnoreCase) -lt 0) { $realValues.Add($real) }
}

$problems = [System.Collections.Generic.List[string]]::new()
foreach ($name in $fixtures.Keys) {
    $text = [string]$fixtures[$name]
    foreach ($real in $realValues) {
        if ($text.IndexOf($real, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $problems.Add("${name}: still contains a real value ($($real.Length) characters long)") }
    }
    foreach ($match in [regex]::Matches($text, $guidPattern)) {
        if (-not $allowedGuids.Contains($match.Value)) { $problems.Add("${name}: unknown GUID") }
    }
    foreach ($match in [regex]::Matches($text, '(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])')) {
        if ($match.Value -ne $fakeAddress) { $problems.Add("${name}: IPv4 address") }
    }
    if ($text -match '(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){4,7}[0-9A-Fa-f]{1,4}(?![0-9A-Fa-f:])') { $problems.Add("${name}: IPv6 address") }
    foreach ($match in [regex]::Matches($text, '[A-Za-z0-9-]+\.onmicrosoft\.com')) {
        if ($match.Value -ne $fakeDomain) { $problems.Add("${name}: tenant domain") }
    }
    if ($text -match '[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+') { $problems.Add("${name}: e-mail address") }
    if ($text -match 'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}') { $problems.Add("${name}: token") }
    if ($text -match '(?i)"(authorization|x-ms-keyvault-network-info|x-ms-keyvault-rbac-assignment-id|x-ms-request-id|x-ms-correlation-request-id|set-cookie)"') { $problems.Add("${name}: a header that must not be kept") }
}
if ($problems.Count -gt 0) {
    $distinct = @($problems | Sort-Object -Unique)
    $distinct | ForEach-Object { Write-Warning $_ }
    throw "The sanitized output still looks real in $($distinct.Count) place(s). Nothing was written."
}

# ---- Write -----------------------------------------------------------------------------------------------
$target = [System.IO.Path]::GetFullPath($OutputDirectory)
[void][System.IO.Directory]::CreateDirectory($target)
$encoding = [System.Text.UTF8Encoding]::new($false)
foreach ($name in $fixtures.Keys) {
    [System.IO.File]::WriteAllText((Join-Path $target "$name.json"), [string]$fixtures[$name], $encoding)
}
$stale = @(Get-ChildItem -LiteralPath $target -Filter '*.json' | Where-Object { -not $fixtures.Contains($_.BaseName) })
foreach ($file in $stale) { Write-Warning "Not written by this run (remove it if it is no longer needed): $($file.Name)" }

Write-Host "Wrote $($fixtures.Count) fixtures to $target"
Write-Host "Replaced $($guidMap.Count) GUIDs, $($names.Count) vault names, $($groups.Count) resource group names, $($versionMap.Count) version IDs and $($tokenMap.Count) paging tokens."
Write-Host "Replaced the key material (n, or x and y) in $($script:keyEdits) key responses."

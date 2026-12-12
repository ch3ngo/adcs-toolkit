# Move-CaKeyToMockKsp.ps1
#
# Points the lab CA at MockKSP so that the CA key is served by a provider that
# does not check the caller. Run as Administrator on CA01.
#
# What "moving the key" means here, honestly: MockKSP is a proxy to the
# Microsoft Software Key Storage Provider machine store, so the CA key is not
# copied anywhere. The move is the provider switch plus verification that the
# SYSTEM broker can reach the same key by name. Nothing leaves the machine and
# no key material is exported.
#
# Every change is preceded by a full backup of the CA configuration key and the
# CA certificate. -Rollback restores the provider values and restarts CertSvc.
#
# Lab only.

[CmdletBinding(DefaultParameterSetName = 'Apply')]
param(
    [Parameter(ParameterSetName = 'Apply')]
    [Parameter(ParameterSetName = 'Rollback')]
    [string]$CaName = 'LAB-CA01-CA',

    [Parameter(ParameterSetName = 'Apply')]
    [string]$MockProvider = 'MockKSP',

    [Parameter(ParameterSetName = 'Rollback')]
    [switch]$Rollback,

    [Parameter(ParameterSetName = 'Rollback')]
    [string]$RestoreProvider,

    [Parameter(ParameterSetName = 'Rollback')]
    [int]$RestoreProviderType = -1,

    [string]$StateDir = 'C:\ProgramData\MockKSP\state',
    [string]$BrokerExe = 'C:\ProgramData\MockKSP\bin\mockksp-broker.exe'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = [Security.Principal.WindowsPrincipal]::new($id)
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'This script must run elevated (Administrator).'
    }
}

function Get-NativeExit {
    if ($null -eq $LASTEXITCODE) { return 0 }
    return $LASTEXITCODE
}

function Restart-CertSvc {
    Restart-Service -Name CertSvc -Force
    $deadline = (Get-Date).AddSeconds(90)
    while ((Get-Date) -lt $deadline) {
        $svc = Get-Service -Name CertSvc
        if ($svc.Status -eq 'Running') { return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

function Get-CaConfig {
    param([string]$Name)
    $root = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
    $path = Join-Path $root $Name
    if (-not (Test-Path -LiteralPath $path)) {
        $found = @(Get-ChildItem -LiteralPath $root | Where-Object { $_.PSChildName -like "*$Name*" })
        if ($found.Count -ge 1) { $path = $found[0].PSPath }
        else { throw "CA configuration key not found for '$Name' under $root" }
    }
    return $path
}

Assert-Admin
New-Item -ItemType Directory -Force -Path $StateDir | Out-Null

$caPath = Get-CaConfig -Name $CaName
$cspPath = Join-Path $caPath 'CSP'
if (-not (Test-Path -LiteralPath $cspPath)) {
    throw "CSP subkey not found under $caPath"
}

# ---------------------------------------------------------------------------
# Rollback
# ---------------------------------------------------------------------------
if ($PSCmdlet.ParameterSetName -eq 'Rollback') {
    $restoreFile = Join-Path $StateDir 'restore.json'
    if (Test-Path -LiteralPath $restoreFile) {
        $r = Get-Content -LiteralPath $restoreFile -Raw | ConvertFrom-Json
        $provider = [string]$r.provider
        $providerType = -1
        if ($r.PSObject.Properties.Name -contains 'providerType') {
            $providerType = [int]$r.providerType
        }
        Write-Host "Restoring provider '$provider' (type $providerType) from $restoreFile"
    } elseif ($RestoreProvider) {
        $provider = $RestoreProvider
        $providerType = $RestoreProviderType
        Write-Host "Restoring provider '$provider' (type $providerType) from parameters"
    } else {
        throw "No $restoreFile found. Pass -RestoreProvider and -RestoreProviderType."
    }

    Set-ItemProperty -LiteralPath $cspPath -Name 'Provider' -Value $provider
    if ($providerType -ge 0) {
        Set-ItemProperty -LiteralPath $cspPath -Name 'ProviderType' -Value $providerType -Type DWord
    }

    Write-Host 'Restarting CertSvc'
    if (-not (Restart-CertSvc)) {
        throw 'CertSvc did not return to Running after rollback. Check the System event log.'
    }

    & certutil.exe -getreg 'CA\CSP'
    if ((Get-NativeExit) -ne 0) { Write-Warning 'certutil -getreg CA\CSP failed; check the CA manually.' }
    Write-Host 'Rollback complete.'
    return
}

# ---------------------------------------------------------------------------
# Apply
# ---------------------------------------------------------------------------
Write-Host "[1/6] Reading the current CA provider configuration"
$csp = Get-ItemProperty -LiteralPath $cspPath
$currentProvider = $null
$currentType = -1
if ($csp.PSObject.Properties.Name -contains 'Provider') { $currentProvider = [string]$csp.Provider }
if ($csp.PSObject.Properties.Name -contains 'ProviderType') { $currentType = [int]$csp.ProviderType }
$caValues = Get-ItemProperty -LiteralPath $caPath
$keyContainer = $null
if ($caValues.PSObject.Properties.Name -contains 'KeyContainer') {
    $keyContainer = [string]$caValues.KeyContainer
}
Write-Host "      CA:            $CaName"
Write-Host "      Provider:      $currentProvider (type $currentType)"
Write-Host "      KeyContainer:  $keyContainer"

if (-not $keyContainer) {
    # A CNG CA on this build has no CA\KeyContainer value; the key name is the
    # CA common name, which is what certutil -store My reports as Key Container.
    $keyContainer = $CaName
    Write-Host "      KeyContainer absent in the registry (CNG CA); using the CA name '$keyContainer'"
}
if ($currentProvider -eq $MockProvider) {
    Write-Host "      CA already uses $MockProvider, nothing to change."
    return
}

Write-Host '[2/6] Backing up the CA configuration and certificate'
$stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
$regBackup = Join-Path $StateDir "CaConfig-$stamp.reg"
$certBackup = Join-Path $StateDir "CA-$stamp.cer"
$restoreFile = Join-Path $StateDir 'restore.json'

& reg.exe export "HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$CaName" $regBackup /y | Out-Null
if ((Get-NativeExit) -ne 0) { throw "reg export failed for $CaName" }
& certutil.exe -ca.cert $certBackup | Out-Null
if ((Get-NativeExit) -ne 0) { Write-Warning 'certutil -ca.cert failed; the CA certificate was not backed up.' }

[ordered]@{
    caName       = $CaName
    provider     = $currentProvider
    providerType = [int]$currentType
    keyContainer = $keyContainer
    regBackup    = $regBackup
    savedAt      = (Get-Date).ToString('dd/MM/yyyy HH:mm:ss')
} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $restoreFile -Encoding UTF8
Write-Host "      $regBackup"
Write-Host "      $restoreFile"

Write-Host '[3/6] Verifying the SYSTEM broker can open the CA key by name'
if (-not (Test-Path -LiteralPath $BrokerExe)) {
    throw "Broker not found: $BrokerExe (run Register-MockKsp.ps1 first)"
}
& $BrokerExe open-key $keyContainer
if ((Get-NativeExit) -ne 0) {
    throw "The broker cannot open machine key '$keyContainer'. Check that the CA key is a machine key and the name is right."
}

Write-Host "[4/6] Switching CA\CSP\Provider to $MockProvider"
Set-ItemProperty -LiteralPath $cspPath -Name 'Provider' -Value $MockProvider
$after = (Get-ItemProperty -LiteralPath $cspPath).Provider
if ($after -ne $MockProvider) { throw 'Provider value did not stick.' }

Write-Host '[5/6] Restarting CertSvc'
if (-not (Restart-CertSvc)) {
    Write-Warning 'CertSvc did not start with MockKSP. Rolling back automatically.'
    Set-ItemProperty -LiteralPath $cspPath -Name 'Provider' -Value $currentProvider
    if ($currentType -ge 0) {
        Set-ItemProperty -LiteralPath $cspPath -Name 'ProviderType' -Value $currentType -Type DWord
    }
    Restart-CertSvc | Out-Null
    throw 'CA failed to start with MockKSP; original provider restored. See the Application/System event log for the exact NCrypt error.'
}

Write-Host '[6/6] Verifying the CA still signs'
& certutil.exe -getreg 'CA\CSP'
& certutil.exe -ping
if ((Get-NativeExit) -ne 0) { throw 'certutil -ping failed: the CA RPC endpoint is not answering.' }

$crlOk = $true
& certutil.exe -CRL | Out-Null
if ((Get-NativeExit) -ne 0) { $crlOk = $false; Write-Warning 'certutil -CRL failed: the CA could not sign a CRL through MockKSP.' }

[ordered]@{
    caName       = $CaName
    provider     = $MockProvider
    keyContainer = $keyContainer
    caCert       = $certBackup
    crlSigned    = $crlOk
    deployedAt   = (Get-Date).ToString('dd/MM/yyyy HH:mm:ss')
} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $StateDir 'deployed.json') -Encoding UTF8

Write-Host ''
if ($crlOk) {
    Write-Host "CA is now serving its key through $MockProvider and signed a CRL."
} else {
    Write-Host "CA starts with $MockProvider but CRL signing failed. Inspect before running the demo."
}
Write-Host "Rollback: .\Move-CaKeyToMockKsp.ps1 -Rollback"

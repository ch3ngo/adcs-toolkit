# Register-MockKsp.ps1
#
# Registers MockKSP as a CNG Key Storage Provider and installs the SYSTEM
# broker service. Run as Administrator on CA01.
#
# The provider registration is mirrored from the live registration of
# "Microsoft Software Key Storage Provider" (read from this machine, not
# hardcoded), then Image is pointed at our DLL. This keeps Type and any other
# provider values identical to a provider Windows already trusts to load.
#
# Lab only. The broker signs for any local caller by design.

[CmdletBinding()]
param(
    [string]$Name = 'MockKSP',
    # Resolved in the body: $PSScriptRoot is empty while parameter defaults are
    # evaluated when the script is started with -File from a non-interactive
    # caller (guestcontrol / scheduled task), which broke registration on CA01.
    [string]$SourceDll = '',
    [string]$SourceExe = '',
    [string]$InstallDir = 'C:\ProgramData\MockKSP\bin',
    [string]$StateDir = 'C:\ProgramData\MockKSP\state'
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

Assert-Admin

$scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $SourceDll) { $SourceDll = Join-Path $scriptRoot '..\bin\mockksp.dll' }
if (-not $SourceExe) { $SourceExe = Join-Path $scriptRoot '..\bin\mockksp-broker.exe' }

$sourceDll = (Resolve-Path -LiteralPath $SourceDll).Path
$sourceExe = (Resolve-Path -LiteralPath $SourceExe).Path
$msKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Providers\Microsoft Software Key Storage Provider'
$mockKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Providers\$Name"

Write-Host "[1/6] Preparing $InstallDir"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $StateDir | Out-Null

# A running broker keeps its image locked; stop it before replacing the binary
# so a re-run is idempotent.
$svc = Get-Service -Name 'MockKspBroker' -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -ne 'Stopped') {
    Write-Host '      stopping the running MockKspBroker service before replacing its binary'
    Stop-Service -Name 'MockKspBroker' -Force
    $deadline = (Get-Date).AddSeconds(30)
    while ((Get-Date) -lt $deadline -and (Get-Service -Name 'MockKspBroker').Status -ne 'Stopped') { Start-Sleep -Milliseconds 250 }
}

$dllPath = Join-Path $InstallDir 'mockksp.dll'
$exePath = Join-Path $InstallDir 'mockksp-broker.exe'
Copy-Item -LiteralPath $sourceDll -Destination $dllPath -Force
Copy-Item -LiteralPath $sourceExe -Destination $exePath -Force
# Users must be able to load the provider DLL from any interactive session.
& icacls.exe $InstallDir /grant '*S-1-5-32-545:(OI)(CI)RX' /T /Q | Out-Null
if ((Get-NativeExit) -ne 0) { throw 'icacls failed to grant read access to the install directory.' }
Write-Host "      DLL: $dllPath"
Write-Host "      EXE: $exePath"

Write-Host "[2/6] Reading the Microsoft Software Key Storage Provider registration"
if (-not (Test-Path -LiteralPath $msKey)) {
    throw "Reference provider key not found: $msKey"
}
$ref = Get-ItemProperty -LiteralPath $msKey
$values = @{}
foreach ($prop in $ref.PSObject.Properties) {
    if ($prop.Name -like 'PS*') { continue }
    $values[$prop.Name] = $prop.Value
}
if (-not $values.ContainsKey('Type')) {
    Write-Warning "Reference provider has no 'Type' value; mirroring what exists."
}
$values.Keys | Sort-Object | ForEach-Object {
    Write-Host ("      mirror {0} = {1}" -f $_, $values[$_])
}

Write-Host "[3/6] Writing $mockKey"
if (Test-Path -LiteralPath $mockKey) {
    Remove-Item -LiteralPath $mockKey -Recurse -Force
}
New-Item -Path $mockKey -Force | Out-Null
foreach ($k in $values.Keys) {
    if ($k -eq 'Image') { continue }
    $v = $values[$k]
    if ($v -is [int] -or $v -is [long]) {
        New-ItemProperty -LiteralPath $mockKey -Name $k -Value ([int]$v) -PropertyType DWord -Force | Out-Null
    } elseif ($v -is [byte[]]) {
        New-ItemProperty -LiteralPath $mockKey -Name $k -Value $v -PropertyType Binary -Force | Out-Null
    } elseif ($v -is [string[]]) {
        New-ItemProperty -LiteralPath $mockKey -Name $k -Value $v -PropertyType MultiString -Force | Out-Null
    } else {
        New-ItemProperty -LiteralPath $mockKey -Name $k -Value ([string]$v) -PropertyType String -Force | Out-Null
    }
}
New-ItemProperty -LiteralPath $mockKey -Name 'Image' -Value $dllPath -PropertyType String -Force | Out-Null
New-ItemProperty -LiteralPath $mockKey -Name 'MockKSP.Esc12Emulation' -Value 'Software emulation of a caller-unaware KSP. Lab only.' -PropertyType String -Force | Out-Null

# The layout BCryptRegisterProvider creates. Without the UM\00010001
# interface block, CNG does not resolve the provider name at all: the name
# lookup returns STATUS_NOT_FOUND (0xC0000225) even though Image is right.
# Measured on CA01, 03/12/2026 (see LAB-CHECKLIST T1).
$umKey = Join-Path $mockKey 'UM'
$ifKey = Join-Path $umKey '00010001'
New-Item -Path $ifKey -Force | Out-Null
New-ItemProperty -LiteralPath $umKey -Name 'Image' -Value $dllPath -PropertyType String -Force | Out-Null
Set-ItemProperty -LiteralPath $ifKey -Name '(default)' -Value 'CRYPT_KEY_STORAGE_INTERFACE' -Force
New-ItemProperty -LiteralPath $ifKey -Name 'Functions' -Value @('KEY_STORAGE') -PropertyType MultiString -Force | Out-Null
# CNG needs the interface Flags value on this build. Without it, every
# NCryptOpenStorageProvider('MockKSP') returns 0x8009001E
# (NTE_PROV_DLL_NOT_FOUND) even though the Image path loads, for any caller.
# Measured on CA01, 11/12/2026: Flags 0x10000 (65536), then one reboot, and
# the provider opens. The reference registrations carry Flags 0x10000 or 0.
New-ItemProperty -LiteralPath $ifKey -Name 'Flags' -Value 0x10000 -PropertyType DWord -Force | Out-Null
Write-Host '      registration written (top level + UM\00010001 interface block)'

Write-Host "[4/6] Installing the broker service"
& $exePath install
if ((Get-NativeExit) -ne 0) { throw 'mockksp-broker.exe install failed.' }

Write-Host "[5/6] Checking the broker pipe"
Start-Sleep -Seconds 1
& $exePath ping
if ((Get-NativeExit) -ne 0) { throw 'Broker did not answer on \\.\pipe\mockksp-broker.' }

Write-Host "[6/6] Checking that CNG sees the provider"
# .NET Framework has no public CngProvider enumeration (CngProvider has no
# static Providers member). The two checks that matter here are the registry
# registration CNG reads and certutil's provider list, which is what consuming
# tools use.
$registered = Test-Path -LiteralPath $mockKey
$csplist = & certutil.exe -csplist 2>&1
$listed = @($csplist | Where-Object { $_ -match [regex]::Escape($Name) }).Count -gt 0
if ($registered -and $listed) {
    Write-Host "      [OK] $Name is registered and listed by certutil -csplist"
} elseif ($registered) {
    Write-Warning "$Name is registered in the registry but certutil -csplist does not list it yet."
} else {
    Write-Warning "$Name is not registered under $mockKey."
}
$csplist | Select-String -Pattern $Name -SimpleMatch | ForEach-Object { Write-Host ("      certutil: " + $_.Line.Trim()) }

$state = [ordered]@{
    provider      = $Name
    dllPath       = $dllPath
    brokerPath    = $exePath
    registeredAt  = (Get-Date).ToString('dd/MM/yyyy HH:mm:ss')
    mirroredFrom  = $msKey
    mirroredValue = @($values.Keys)
}
$stateFile = Join-Path $StateDir 'registration.json'
$state | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $stateFile -Encoding UTF8
Write-Host "      state written to $stateFile"

Write-Host ''
Write-Host 'MockKSP registered. Next:'
Write-Host '  - as alice: certutil -csp MockKSP -key   (should enumerate machine keys)'
Write-Host '  - as admin: Move-CaKeyToMockKsp.ps1 to point the CA at MockKSP'

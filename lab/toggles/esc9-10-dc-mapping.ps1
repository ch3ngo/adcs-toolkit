<#
esc9-10-dc-mapping.ps1
Toggles the DC-side certificate mapping knobs behind ESC9, ESC10 and ESC16:

  HKLM\SYSTEM\CurrentControlSet\Services\Kdc
      StrongCertificateBindingEnforcement  (REG_DWORD)
          0 = legacy/weak UPN mapping, 1 = compatibility, 2 = full
  HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel
      CertificateMappingMethods            (REG_DWORD)
          0x18 = default (no UPN mapping), 0x1f = UPN mapping allowed (ESC10)
          0x4  = the UPN-mapping bit on its own

  -On                SCBE=1, CMM=0x1f (the ESC9/ESC10 lab condition)
  -Off               restore the ORIGINAL state saved in the state file:
                      set each value back to what it was before the first
                      toggle, and DELETE it if it was absent. It does not
                      hardcode SCBE=2 any more.
  -Value <int>       explicit SCBE value; -Methods <int> explicit CMM value
  -Status            print both values

Why this changed (02/12/2026): the old -Off wrote SCBE=2 explicitly. On the
unpatched build that did nothing, but on the patched branches it forced full
enforcement and hid each branch's real default. The state file now keeps
OriginalScbe/OriginalCmm (-1 means the value was absent) and -Off restores them.

LAB NOTE: this VM is 20348.587, which predates KB5014754 (10/05/2022).
StrongCertificateBindingEnforcement is not read by the KDC on this build at all:
the value is written and reported for completeness and for the patched branches,
but the pre-patch KDC already performs weak UPN mapping. CertificateMappingMethods
is honoured by Schannel and does change behaviour.

Run on DC01 as Administrator.
#>

param(
    [switch]$On,
    [switch]$Off,
    [switch]$Status,
    [int]$Value = -1,
    [int]$Methods = -1
)

$ErrorActionPreference = 'Stop'
$kdcKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc'
$schKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel'
$stateDir = 'C:\lab\state'
New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
$statePath = Join-Path $stateDir 'esc9-10-dc-mapping.json'

function Get-RegValue {
    param([string]$Path, [string]$Name)
    try {
        $p = Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop
        return [int]$p.$Name
    } catch { return $null }
}

function Remove-RegValue {
    param([string]$Path, [string]$Name)
    Remove-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue
}

function Show-State {
    $scbe = Get-RegValue $kdcKey 'StrongCertificateBindingEnforcement'
    $cmm = Get-RegValue $schKey 'CertificateMappingMethods'
    $build = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
    $ubr = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR
    Write-Host "build=$build.$ubr"
    Write-Host ("StrongCertificateBindingEnforcement = {0}" -f $(if ($null -eq $scbe) { '(absent, build default)' } else { $scbe }))
    Write-Host ("CertificateMappingMethods            = {0}" -f $(if ($null -eq $cmm) { '(absent, default 0x18)' } else { ('0x{0:X}' -f $cmm) }))
    $upn = ($null -ne $cmm -and (($cmm -band 0x4) -ne 0))
    Write-Host ("Schannel UPN mapping (0x4)           = {0}" -f $(if ($upn) { 'ENABLED (ESC10 condition)' } else { 'disabled' }))
    if ([int]$build -lt 20348 -or ($build -eq 20348 -and [int]$ubr -lt 726)) {
        Write-Host 'NOTE: pre-KB5014754 build. SCBE is not enforced by this KDC: PKINIT already uses weak UPN mapping.'
    }
    Write-Host "STATUS: esc9_10_scbe=$scbe esc10_methods=$cmm esc10_upn=$upn"
}

if (-not ($On -or $Off -or $Status -or $Value -ge 0 -or $Methods -ge 0)) { $Status = $true }
if ($Status -and -not $On -and -not $Off -and $Value -lt 0 -and $Methods -lt 0) { Show-State; return }

$beforeScbe = Get-RegValue $kdcKey 'StrongCertificateBindingEnforcement'
$beforeCmm = Get-RegValue $schKey 'CertificateMappingMethods'

# Original state (-1 = the value was absent). Keep the first recorded original
# across repeated -On calls so a later -Off still restores the real baseline.
$prior = $null
if (Test-Path $statePath) {
    try { $prior = Get-Content $statePath -Raw | ConvertFrom-Json } catch { $prior = $null }
}
$origScbe = -1
$origCmm = -1
if ($prior -and ($prior.PSObject.Properties.Name -contains 'OriginalScbe')) { $origScbe = [int]$prior.OriginalScbe }
elseif ($null -ne $beforeScbe) { $origScbe = [int]$beforeScbe }
if ($prior -and ($prior.PSObject.Properties.Name -contains 'OriginalCmm')) { $origCmm = [int]$prior.OriginalCmm }
elseif ($null -ne $beforeCmm) { $origCmm = [int]$beforeCmm }

$newScbe = $null
$newCmm = $null
$removeScbe = $false
$removeCmm = $false

if ($On) {
    $newScbe = 1
    $newCmm = 0x1f
} elseif ($Off) {
    if ($origScbe -ge 0) { $newScbe = $origScbe } else { $removeScbe = $true }
    if ($origCmm -ge 0) { $newCmm = $origCmm } else { $removeCmm = $true }
} else {
    if ($Value -ge 0) { $newScbe = $Value }
    if ($Methods -ge 0) { $newCmm = $Methods }
}

$afterScbe = if ($removeScbe) { -1 } elseif ($null -ne $newScbe) { [int]$newScbe } else { $origScbe }
$afterCmm = if ($removeCmm) { -1 } elseif ($null -ne $newCmm) { [int]$newCmm } else { $origCmm }

@{
    Toggle        = 'esc9-10-dc-mapping'
    OriginalScbe  = $origScbe
    OriginalCmm   = $origCmm
    BeforeScbe    = $(if ($null -eq $beforeScbe) { -1 } else { [int]$beforeScbe })
    BeforeCmm     = $(if ($null -eq $beforeCmm) { -1 } else { [int]$beforeCmm })
    AfterScbe     = $afterScbe
    AfterCmm      = $afterCmm
    At            = (Get-Date).ToString('s')
    Action        = $(if ($On) { 'On' } elseif ($Off) { 'Off' } else { 'Explicit' })
} | ConvertTo-Json | Set-Content -Path $statePath -Encoding UTF8

$scbeChanged = $false
if ($removeScbe) {
    Remove-RegValue $kdcKey 'StrongCertificateBindingEnforcement'
    Write-Host 'StrongCertificateBindingEnforcement deleted (restored absent)'
    $scbeChanged = $true
} elseif ($null -ne $newScbe) {
    if (-not (Test-Path $kdcKey)) { New-Item -Path $kdcKey -Force | Out-Null }
    Set-ItemProperty -Path $kdcKey -Name 'StrongCertificateBindingEnforcement' -Value ([int]$newScbe) -Type DWord
    Write-Host "StrongCertificateBindingEnforcement $beforeScbe -> $newScbe"
    $scbeChanged = ($newScbe -ne $beforeScbe)
}
if ($removeCmm) {
    Remove-RegValue $schKey 'CertificateMappingMethods'
    Write-Host 'CertificateMappingMethods deleted (restored absent, default 0x18)'
} elseif ($null -ne $newCmm) {
    Set-ItemProperty -Path $schKey -Name 'CertificateMappingMethods' -Value ([int]$newCmm) -Type DWord
    Write-Host ("CertificateMappingMethods 0x{0:X} -> 0x{1:X}" -f [int]$beforeCmm, [int]$newCmm)
}

if ($scbeChanged) {
    Restart-Service kdc -Force
    Start-Sleep -Seconds 5
    Write-Host "kdc=$((Get-Service kdc).Status)"
}

Show-State
Write-Host 'RESULT: ESC9_10_TOGGLE_OK'

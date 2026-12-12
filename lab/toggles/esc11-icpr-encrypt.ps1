<#
esc11-icpr-encrypt.ps1
Toggles IF_ENFORCEENCRYPTICERTREQUEST (0x200) in CA\InterfaceFlags on
LAB-CA01-CA.

The MS-WCCE ICertPassage (ICPR) interface accepts NTLM when this bit is clear,
which is the ESC11 relay condition. Pre-May-2022 CAs had it clear by default;
this build has it set (InterfaceFlags 1601 = 0x641).

  -On      clear the bit (vulnerable, ICPR accepts unauthenticated/NTLM)
  -Off     set the bit (secure default, E_ACCESSDENIED for relayed requests)
  -Status  print the flags and the bit

Previous value is recorded in C:\lab\state\esc11-icpr-encrypt.json and certsvc
is restarted, because InterfaceFlags is read at service start.

Run on CA01 as local Administrator.
#>

param(
    [switch]$On,
    [switch]$Off,
    [switch]$Status,
    [string]$CAName = 'LAB-CA01-CA'
)

$ErrorActionPreference = 'Stop'
$bit = 0x200
$caKey = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$CAName"
$stateDir = 'C:\lab\state'
New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
$statePath = Join-Path $stateDir 'esc11-icpr-encrypt.json'

function Get-InterfaceFlags {
    [int](Get-ItemProperty -Path $caKey -Name InterfaceFlags).InterfaceFlags
}

function Show-State {
    $v = Get-InterfaceFlags
    $enforced = (($v -band $bit) -ne 0)
    Write-Host ("InterfaceFlags = {0} (0x{1:X})" -f $v, $v)
    Write-Host ("IF_ENFORCEENCRYPTICERTREQUEST (0x200) = {0}" -f $(if ($enforced) { 'SET (ESC11 blocked)' } else { 'CLEAR (ESC11 exploitable)' }))
    Write-Host "STATUS: esc11=$(if ($enforced) { 'OFF' } else { 'ON' }) value=$v"
}

if (-not ($On -or $Off -or $Status)) { $Status = $true }
if ($Status) { Show-State; return }

$before = Get-InterfaceFlags
$after = if ($On) { $before -band (-bnot $bit) } else { $before -bor $bit }
$after = [int]$after

@{
    Toggle  = 'esc11-icpr-encrypt'
    Setting = "$caKey\InterfaceFlags"
    Before  = $before
    After   = $after
    At      = (Get-Date).ToString('s')
    Action  = $(if ($On) { 'On' } else { 'Off' })
} | ConvertTo-Json | Set-Content -Path $statePath -Encoding UTF8

Set-ItemProperty -Path $caKey -Name InterfaceFlags -Value ([int]$after) -Type DWord
Write-Host ("InterfaceFlags {0} -> {1}" -f $before, $after)

Restart-Service certsvc -Force
Start-Sleep -Seconds 8
Write-Host "certsvc=$((Get-Service certsvc).Status)"
Show-State
Write-Host 'RESULT: ESC11_TOGGLE_OK'

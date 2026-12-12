<#
esc6-editf-san.ps1
Toggles EDITF_ATTRIBUTESUBJECTALTNAME2 (0x40000) on LAB-CA01-CA.

When set, the CA copies the san: request attribute into the issued
certificate's Subject Alternative Name for templates that do not otherwise
supply it, which is the ESC6 condition.

  -On      set the bit (vulnerable)
  -Off     clear the bit (secure, default 1114446 does not include it)
  -Status  print the current value and whether the bit is set

Every change records the previous value in C:\lab\state\esc6-editf-san.json
and restarts certsvc so the policy module reloads the flag.

Run on CA01 as local Administrator.
#>

param(
    [switch]$On,
    [switch]$Off,
    [switch]$Status,
    [string]$CAName = 'LAB-CA01-CA'
)

$ErrorActionPreference = 'Stop'
$bit = 0x40000
$policyKey = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$CAName\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy"
$stateDir = 'C:\lab\state'
New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
$statePath = Join-Path $stateDir 'esc6-editf-san.json'

function Get-EditFlags {
    (Get-ItemProperty -Path $policyKey -Name EditFlags).EditFlags
}

function Show-State {
    $v = Get-EditFlags
    $set = (($v -band $bit) -ne 0)
    Write-Host ("EditFlags = {0} (0x{1:X})" -f $v, $v)
    Write-Host ("EDITF_ATTRIBUTESUBJECTALTNAME2 (0x40000) = {0}" -f $(if ($set) { 'SET (ESC6 exploitable)' } else { 'CLEAR (ESC6 not exploitable)' }))
    Write-Host "STATUS: esc6=$($(if ($set) { 'ON' } else { 'OFF' })) value=$v"
}

if (-not ($On -or $Off -or $Status)) { $Status = $true }

if ($Status) { Show-State; return }

if (-not (Test-Path $policyKey)) { throw "policy key not found: $policyKey" }

$before = Get-EditFlags
$after = if ($On) { $before -bor $bit } else { $before -band (-bnot $bit) }
$after = [int]$after

@{
    Toggle   = 'esc6-editf-san'
    Setting  = "$policyKey\EditFlags"
    Before   = $before
    After    = $after
    At       = (Get-Date).ToString('s')
    Action   = $(if ($On) { 'On' } else { 'Off' })
} | ConvertTo-Json | Set-Content -Path $statePath -Encoding UTF8

Set-ItemProperty -Path $policyKey -Name EditFlags -Value ([int]$after) -Type DWord
Write-Host ("EditFlags {0} -> {1} (state saved to {2})" -f $before, $after, $statePath)

Restart-Service certsvc -Force
Start-Sleep -Seconds 8
Write-Host "certsvc=$((Get-Service certsvc).Status)"
Show-State
Write-Host 'RESULT: ESC6_TOGGLE_OK'

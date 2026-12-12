<#
esc16-disable-sidext.ps1
Toggles policy\DisableExtensionList on LAB-CA01-CA for the SID security
extension 1.3.6.1.4.1.311.25.2 (szOID_NTDS_CA_SECURITY_EXT).

While the OID is listed, the CA strips the SID security extension from every
certificate it issues regardless of the template, which is the ESC16 condition
(variant A: weak UPN mapping on the DC; variant B: ESC6 supplies the SID as a
SAN URL instead).

  -On      add 1.3.6.1.4.1.311.25.2 (vulnerable)
  -Off     remove it (default, empty list)
  -Status  print the multi-string value

Previous value is recorded in C:\lab\state\esc16-disable-sidext.json and
certsvc is restarted, because the policy module reads the list at start.

Run on CA01 as local Administrator.
#>

param(
    [switch]$On,
    [switch]$Off,
    [switch]$Status,
    [string]$CAName = 'LAB-CA01-CA',
    [string]$Oid = '1.3.6.1.4.1.311.25.2'
)

$ErrorActionPreference = 'Stop'
$policyKey = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$CAName\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy"
$stateDir = 'C:\lab\state'
New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
$statePath = Join-Path $stateDir 'esc16-disable-sidext.json'

function Get-DisableList {
    try {
        $v = (Get-ItemProperty -Path $policyKey -Name DisableExtensionList -ErrorAction Stop).DisableExtensionList
        if ($null -eq $v) { return @() }
        return @($v | Where-Object { $_ -ne '' })
    } catch { return @() }
}

function Show-State {
    $list = Get-DisableList
    Write-Host ("DisableExtensionList = [{0}]" -f ($list -join ', '))
    $set = $list -contains $Oid
    Write-Host ("{0} listed = {1}" -f $Oid, $(if ($set) { 'YES (ESC16 variant A active)' } else { 'no' }))
    Write-Host "STATUS: esc16=$(if ($set) { 'ON' } else { 'OFF' }) count=$($list.Count)"
}

if (-not ($On -or $Off -or $Status)) { $Status = $true }
if ($Status) { Show-State; return }

$before = Get-DisableList
if ($On) {
    $after = @($before + $Oid | Select-Object -Unique)
} else {
    $after = @($before | Where-Object { $_ -ne $Oid })
}
if ($after.Count -eq 0) { $after = @('') }   # REG_MULTI_SZ cannot be an empty array

@{
    Toggle  = 'esc16-disable-sidext'
    Setting = "$policyKey\DisableExtensionList"
    Before  = ($before -join ',')
    After   = ($after -join ',')
    At      = (Get-Date).ToString('s')
    Action  = $(if ($On) { 'On' } else { 'Off' })
} | ConvertTo-Json | Set-Content -Path $statePath -Encoding UTF8

New-ItemProperty -Path $policyKey -Name DisableExtensionList -Value ([string[]]$after) -PropertyType MultiString -Force | Out-Null
Write-Host ("DisableExtensionList [{0}] -> [{1}]" -f ($before -join ','), ($after -join ','))

Restart-Service certsvc -Force
Start-Sleep -Seconds 8
Write-Host "certsvc=$((Get-Service certsvc).Status)"
Show-State
Write-Host 'RESULT: ESC16_TOGGLE_OK'

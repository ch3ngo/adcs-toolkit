<#
2C-50-ca-esc16-list.ps1
Wave 2C-tuned: toggle the ESC16 DisableExtensionList entry for the SID security
extension (1.3.6.1.4.1.311.25.2) on the CA, restart CertSvc and read back both
registry locations plus the EditFlags DisableExtensionList bit (0x4).

Run on CA01 as local Administrator.

Parameters:
  -Action on | off | status
  -Tag    evidence tag
#>

param(
    [ValidateSet('on', 'off', 'status')][string]$Action = 'status',
    [string]$Tag = 'esc16'
)

$ErrorActionPreference = 'Continue'
$oid = '1.3.6.1.4.1.311.25.2'
$report = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $report.Add($s); Write-Host $s }
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null

$cfgRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
$caKey = Get-ChildItem $cfgRoot -ErrorAction SilentlyContinue |
    Where-Object { $_.PSChildName -ne 'Configuration' } | Select-Object -First 1
if (-not $caKey) { Say 'CA_KEY_NOT_FOUND'; exit 1 }
$ca = $caKey.PSChildName
Say ("host={0} ca={1} action={2} time={3}" -f $env:COMPUTERNAME, $ca, $Action, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))

$moduleRoot = Join-Path $caKey.PSPath 'PolicyModules'
$modules = @(Get-ChildItem $moduleRoot -ErrorAction SilentlyContinue)
foreach ($m in $modules) {
    $modName = $m.PSChildName
    $modList = (Get-ItemProperty -Path $m.PSPath -Name 'DisableExtensionList' -ErrorAction SilentlyContinue).DisableExtensionList
    $modText = if ($null -eq $modList) { 'ABSENT' } else { ($modList -join ';') }
    Say ("module={0} list={1}" -f $modName, $modText)
}
$polList = (Get-ItemProperty -Path (Join-Path $caKey.PSPath 'policy') -Name 'DisableExtensionList' -ErrorAction SilentlyContinue).DisableExtensionList
Say ("policy_level_list={0}" -f $(if ($null -eq $polList) { 'ABSENT' } else { ($polList -join ';') }))
$edit = (Get-ItemProperty -Path (Join-Path $caKey.PSPath 'policy') -Name 'EditFlags' -ErrorAction SilentlyContinue).EditFlags
Say ("EditFlags=0x{0:X} DisableExtensionList_bit={1}" -f [int]$edit, [bool]([int]$edit -band 0x4))

if ($Action -eq 'status') {
    $report | Set-Content "C:\lab\export\2C-esc16-$Tag.txt" -Encoding UTF8
    Say "WROTE C:\lab\export\2C-esc16-$Tag.txt"
    exit 0
}

$target = @($modules | Select-Object -First 1)
if ($target.Count -eq 0) { Say 'NO_POLICY_MODULE'; exit 1 }
$modKey = $target[0].PSPath

if ($Action -eq 'on') {
    Set-ItemProperty -Path $modKey -Name 'DisableExtensionList' -Value ([string[]]@($oid)) -Type MultiString
    Say "set=on oid=$oid"
} else {
    Remove-ItemProperty -Path $modKey -Name 'DisableExtensionList' -ErrorAction SilentlyContinue
    Say 'set=off value_deleted'
}

try {
    Restart-Service CertSvc -Force -ErrorAction Stop
    Say 'certsrv_restarted=yes'
} catch {
    Say ("certsrv_restart_failed={0}" -f $_.Exception.Message)
}
Start-Sleep -Seconds 8
$svc = Get-Service CertSvc -ErrorAction SilentlyContinue
Say ("certsrv_status={0}" -f $svc.Status)

$readBack = (Get-ItemProperty -Path $modKey -Name 'DisableExtensionList' -ErrorAction SilentlyContinue).DisableExtensionList
Say ("readback={0}" -f $(if ($null -eq $readBack) { 'ABSENT' } else { ($readBack -join ';') }))

$report | Set-Content "C:\lab\export\2C-esc16-$Tag.txt" -Encoding UTF8
Say "WROTE C:\lab\export\2C-esc16-$Tag.txt"

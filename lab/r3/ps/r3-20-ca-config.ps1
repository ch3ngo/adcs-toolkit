<#
r3-20-ca-config.ps1
R3 re-test helper (block P items 68/74). Reads and writes the CA policy-module
configuration on the RIGHT key:

  HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA>\
      PolicyModules\CertificateAuthority_MicrosoftDefault.Policy

Parameters:
  -SetEditFlags ''            leave EditFlags unchanged
                '0x35014E'  write that DWORD to the module and restart CertSvc
  -DisableExt   status        read only
                on            add 1.3.6.1.4.1.311.25.2 to DisableExtensionList
                off           remove it (value deleted)
  -Tag          evidence tag

Always prints the CA-level EditFlags too, so the wrong key stays visible.
Run on CA01 as local Administrator. Writes C:\lab\export\r3-ca-<tag>.txt.
#>
param(
    [string]$SetEditFlags = '',
    [ValidateSet('status', 'on', 'off')][string]$DisableExt = 'status',
    [string]$Tag = 'r3',
    [switch]$NoRestart
)
$ErrorActionPreference = 'Continue'
$oid = '1.3.6.1.4.1.311.25.2'
$report = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $report.Add($s); Write-Host $s }
function GetVal { param($Path, [string]$Name) $v = (Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue).$Name; if ($null -eq $v) { 'ABSENT' } else { $v } }
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null

$cfgRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
$caKey = Get-ChildItem $cfgRoot -ErrorAction SilentlyContinue |
    Where-Object { $_.PSChildName -ne 'Configuration' } | Select-Object -First 1
if (-not $caKey) { Say 'CA_KEY_NOT_FOUND'; exit 1 }
$ca = $caKey.PSChildName
$mods = @(Get-ChildItem (Join-Path $caKey.PSPath 'PolicyModules') -ErrorAction SilentlyContinue)
$mod = $mods | Where-Object { $_.PSChildName -like '*MicrosoftDefault*' } | Select-Object -First 1
if (-not $mod) { $mod = $mods | Select-Object -First 1 }
if (-not $mod) { Say 'POLICY_MODULE_NOT_FOUND'; exit 1 }

Say ("host={0} ca={1} module={2} tag={3} time={4}" -f $env:COMPUTERNAME, $ca, $mod.PSChildName, $Tag, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
Say ("CA_level_EditFlags={0}" -f (GetVal $caKey.PSPath 'EditFlags'))
Say ("module_EditFlags_before={0}" -f (GetVal $mod.PSPath 'EditFlags'))
Say ("module_DisableExtensionList_before={0}" -f ((GetVal $mod.PSPath 'DisableExtensionList') -join ';'))
Say ("InterfaceFlags={0}" -f (GetVal $caKey.PSPath 'InterfaceFlags'))
Say ("AuditFilter={0}" -f (GetVal $caKey.PSPath 'AuditFilter'))

$changed = $false
if ($SetEditFlags -ne '') {
    $s = $SetEditFlags.Trim()
    if ($s -match '^0[xX]') { $n = [Convert]::ToInt32($s.Substring(2), 16) }
    elseif ($s -match '^[0-9A-Fa-f]+$' -and $s -match '[A-Fa-f]') { $n = [Convert]::ToInt32($s, 16) }
    else { $n = [int]$s }
    $cur = (Get-ItemProperty -Path $mod.PSPath -Name 'EditFlags' -ErrorAction SilentlyContinue).EditFlags
    if ($null -eq $cur -or [int]$cur -ne $n) {
        Set-ItemProperty -Path $mod.PSPath -Name 'EditFlags' -Value $n -Type DWord
        Say ("set_module_EditFlags=0x{0:X}" -f $n)
        $changed = $true
    } else { Say "module_EditFlags_unchanged" }
}

if ($DisableExt -eq 'on') {
    $cur = @((Get-ItemProperty -Path $mod.PSPath -Name 'DisableExtensionList' -ErrorAction SilentlyContinue).DisableExtensionList)
    if ($cur -notcontains $oid) {
        Set-ItemProperty -Path $mod.PSPath -Name 'DisableExtensionList' -Value ([string[]]@($oid)) -Type MultiString
        Say "set_DisableExtensionList=on oid=$oid"
        $changed = $true
    } else { Say 'DisableExtensionList_unchanged(already on)' }
} elseif ($DisableExt -eq 'off') {
    $cur = @((Get-ItemProperty -Path $mod.PSPath -Name 'DisableExtensionList' -ErrorAction SilentlyContinue).DisableExtensionList)
    if ($cur -contains $oid) {
        Remove-ItemProperty -Path $mod.PSPath -Name 'DisableExtensionList' -ErrorAction SilentlyContinue
        Say 'set_DisableExtensionList=off (value deleted)'
        $changed = $true
    } else { Say 'DisableExtensionList_unchanged(already off)' }
}

if ($changed -and -not $NoRestart) {
    try { Restart-Service CertSvc -Force -ErrorAction Stop; Say 'certsrv_restarted=yes' }
    catch { Say ("certsrv_restart_failed={0}" -f $_.Exception.Message) }
    Start-Sleep -Seconds 10
} elseif ($changed -and $NoRestart) { Say 'certsrv_restart=skipped(NoRestart)' }

Say ("module_EditFlags_after={0}" -f (GetVal $mod.PSPath 'EditFlags'))
$v = (Get-ItemProperty -Path $mod.PSPath -Name 'EditFlags' -ErrorAction SilentlyContinue).EditFlags
if ($null -ne $v) {
    Say ("module_EditFlags_hex=0x{0:X} bit_0x4={1} bit_0x40000={2}" -f [int]$v, [bool]([int]$v -band 0x4), [bool]([int]$v -band 0x40000))
}
Say ("module_DisableExtensionList_after={0}" -f ((GetVal $mod.PSPath 'DisableExtensionList') -join ';'))
Say ("certsrv_status={0}" -f (Get-Service CertSvc).Status)
$report | Set-Content "C:\lab\export\r3-ca-$Tag.txt" -Encoding UTF8
Say "WROTE C:\lab\export\r3-ca-$Tag.txt"

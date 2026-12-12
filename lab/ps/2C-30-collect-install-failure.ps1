<#
2C-30-collect-install-failure.ps1
Wave 2C: collect the evidence for a cumulative update that did not reach the
expected build. Read-only.

Captures UBR, package state, the 2C install log, the CBS tail (including the
Startup/error lines) and the DISM tail, and writes one file under
C:\lab\export\2C-install-failure-<KB>.txt.

Run on the guest that failed.
#>

param(
    [Parameter(Mandatory = $true)][string]$Kb,
    [int]$CbsLines = 200,
    [int]$DismLines = 80
)

$ErrorActionPreference = 'Continue'
$report = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $report.Add($s); Write-Host $s }
function Section { param([string]$s) Say ''; Say "=== $s ===" }
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null

Section 'HOST'
Say ("host={0} time={1}" -f $env:COMPUTERNAME, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
Say ("CurrentBuild={0}.{1}" -f $cv.CurrentBuildNumber, $cv.UBR)
Get-PSDrive C | ForEach-Object { Say ("C_free_gb={0:N1}" -f ($_.Free/1GB)) }
Say ("ram_gb={0}" -f [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB, 1))

Section 'PACKAGE STATE'
$pk = @(Get-WindowsPackage -Online -ErrorAction SilentlyContinue | Where-Object { $_.PackageName -like "*$Kb*" -or $_.PackageName -like '*RollupFix*' })
foreach ($p in $pk) { Say ("{0} state={1}" -f $p.PackageName, $p.PackageState) }
Say ("matching_packages={0}" -f $pk.Count)

Section '2C INSTALL LOG'
$log = "C:\lab\logs\2C-install-$Kb.log"
if (Test-Path $log) { Get-Content $log -Tail 40 | ForEach-Object { Say $_ } } else { Say 'NO 2C INSTALL LOG' }

Section "CBS TAIL (last $CbsLines lines, filtered for state and errors)"
$cbs = 'C:\Windows\Logs\CBS\CBS.log'
if (Test-Path $cbs) {
    $tail = Get-Content $cbs -Tail $CbsLines
    $tail | ForEach-Object { Say $_ }
} else { Say 'NO CBS LOG' }

Section 'CBS ERROR/STARTUP LINES (last 3000 lines)'
if (Test-Path $cbs) {
    Get-Content $cbs -Tail 3000 |
        Select-String -Pattern 'Error|Failed|0x8|Startup:|corrupt|RollupFix' |
        Select-Object -Last 40 | ForEach-Object { Say $_.Line }
}

Section "DISM TAIL (last $DismLines lines)"
$dism = 'C:\Windows\Logs\DISM\dism.log'
if (Test-Path $dism) { Get-Content $dism -Tail $DismLines | ForEach-Object { Say $_ } } else { Say 'NO DISM LOG' }

Section 'PENDING'
Say ("reboot_pending_cbs={0}" -f (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'))
Say ("reboot_required_wu={0}" -f (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'))

$outFile = "C:\lab\export\2C-install-failure-$Kb.txt"
$report | Set-Content -Path $outFile -Encoding UTF8
Say ''
Say "WROTE $outFile"

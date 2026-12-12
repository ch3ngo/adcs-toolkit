<#
2C-32-ca01-preflight.ps1
Wave 2C-rest, fix-plan step 0b: clean pre-flight on CA01 from a freshly restored
esc-full. Read-only: records the pending-reboot state, the servicing packages,
the CBS plan state, disk, staged updates and service health.

Clean means: no RebootPending, no PackagesPending, no pending.xml, ExecuteState
0xffffffff (idle), Package_for_ServicingStack_677 Installed, C: with room.

Writes C:\lab\export\2C-ca01-preflight.txt
#>

param(
    [string]$Tag = 'ca01-preflight'
)

$ErrorActionPreference = 'Continue'
$report = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $report.Add($s); Write-Host $s }
function Section { param([string]$s) Say ''; Say "=== $s ===" }
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null

$cbsKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing'

Section 'HOST'
Say ("host={0} tag={1} time={2}" -f $env:COMPUTERNAME, $Tag, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
Say ("CurrentBuild={0}.{1}" -f $cv.CurrentBuildNumber, $cv.UBR)
Say ("boot_time={0}" -f (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('dd/MM/yyyy HH:mm:ss'))

Section 'PENDING'
Say ("RebootPending={0}" -f (Test-Path "$cbsKey\RebootPending"))
Say ("PackagesPending={0}" -f (Test-Path "$cbsKey\PackagesPending"))
Say ("pending.xml={0}" -f (Test-Path C:\Windows\WinSxS\pending.xml))
$es = (Get-ItemProperty $cbsKey -Name ExecuteState -ErrorAction SilentlyContinue).ExecuteState
if ($null -eq $es) { Say 'ExecuteState=ABSENT' } else { Say ("ExecuteState=0x{0:x8}" -f [int]$es) }
Say ("WU_RebootRequired={0}" -f (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'))
Say ("CBS_SessionsPending={0}" -f (Test-Path "$cbsKey\SessionsPending"))
$pp = @(Get-ChildItem "$cbsKey\PackagesPending" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty PSChildName)
Say ("PackagesPending_names={0}" -f ($pp -join ','))
$sess = @(Get-ChildItem "$cbsKey\Sessions" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty PSChildName)
Say ("CBS_sessions_count={0}" -f $sess.Count)
$sm = @()
foreach ($s in $sess) {
    $st = (Get-ItemProperty "$cbsKey\Sessions\$s" -ErrorAction SilentlyContinue).SessionState
    $sm += "$s=$st"
}
Say ("CBS_session_states={0}" -f ($sm -join ' '))

Section 'SERVICING PACKAGES'
foreach ($p in @(Get-WindowsPackage -Online -ErrorAction SilentlyContinue |
        Where-Object { $_.PackageName -like '*ServicingStack*' -or $_.PackageName -like '*RollupFix*' })) {
    Say ("{0} state={1}" -f $p.PackageName, $p.PackageState)
}

Section 'STAGED UPDATES'
Get-ChildItem 'C:\lab\updates' -Filter '*.msu' -ErrorAction SilentlyContinue |
    Sort-Object Name | ForEach-Object { Say ("{0} size_mb={1:N1}" -f $_.Name, ($_.Length/1MB)) }
Say ("expand_dirs={0}" -f (@(Get-ChildItem 'C:\lab\updates' -Directory -ErrorAction SilentlyContinue).Name -join ','))

Section 'DISK'
Get-PSDrive C | ForEach-Object { Say ("C_free_gb={0:N1} used_gb={1:N1}" -f ($_.Free/1GB), ($_.Used/1GB)) }
Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'" | ForEach-Object { Say ("C_size_gb={0:N1}" -f ($_.Size/1GB)) }

Section 'SERVICES'
foreach ($s in @('CertSvc', 'W3SVC', 'WAS', 'ADWS', 'NTDS', 'Kdc')) {
    $svc = Get-Service $s -ErrorAction SilentlyContinue
    if ($svc) { Say ("{0}={1}/{2}" -f $s, $svc.Status, $svc.StartType) } else { Say ("{0}=ABSENT" -f $s) }
}

Section 'PROCESSES'
foreach ($p in @('TiWorker', 'TrustedInstaller', 'dism', 'DismHost', 'w3wp')) {
    $x = Get-Process $p -ErrorAction SilentlyContinue
    if ($x) { Say ("{0} count={1} cpu={2:N0}s" -f $p, @($x).Count, (($x | Measure-Object CPU -Sum).Sum)) } else { Say ("{0}=none" -f $p) }
}

Section 'RAM'
Say ("ram_gb={0}" -f [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB, 1))
Say ("defender_realtime={0}" -f (Get-MpPreference -ErrorAction SilentlyContinue).DisableRealtimeMonitoring)

Section 'CBS TAIL BEFORE'
if (Test-Path 'C:\Windows\Logs\CBS\CBS.log') {
    $l = Get-Item 'C:\Windows\Logs\CBS\CBS.log'
    Say ("cbs_log_mb={0:N1} last_write={1}" -f ($l.Length/1MB), $l.LastWriteTime.ToString('dd/MM/yyyy HH:mm:ss'))
    Get-Content $l.FullName -Tail 8 | ForEach-Object { Say $_ }
}

$out = "C:\lab\export\2C-$Tag.txt"
$report | Set-Content -Path $out -Encoding UTF8
Say "WROTE $out"

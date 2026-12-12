<#
2C-31-dc01-cbs-baseline.ps1
Wave 2C-rest, fix-plan step 0a: extract the CBS timeline of DC01's successful
KB5013944 install so CA01's run can be compared phase by phase.

Read-only. Handles the log having rolled into CbsPersist_*.log / .cab (the .cab
ones cannot be read as text, they are listed but not parsed).

Writes C:\lab\export\2C-dc01-cbs-baseline-5013944.txt
#>

param(
    [string]$Kb = 'KB5013944',
    [int]$MaxLines = 200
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

Section 'CBS LOG FILES'
$logs = @(Get-ChildItem 'C:\Windows\Logs\CBS\CBS*.log', 'C:\Windows\Logs\CBS\CbsPersist_*.log' -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime)
foreach ($l in $logs) {
    Say ("{0} size_mb={1:N1} last_write={2}" -f $l.Name, ($l.Length/1MB), $l.LastWriteTime.ToString('dd/MM/yyyy HH:mm:ss'))
}
$cabs = @(Get-ChildItem 'C:\Windows\Logs\CBS\*.cab' -ErrorAction SilentlyContinue)
Say ("cbs_cab_count={0}" -f $cabs.Count)
foreach ($c in $cabs) { Say ("{0} size_kb={1:N0}" -f $c.Name, ($c.Length/1KB)) }

# 20348.707 is the build the CU installs; the CU package name carries the UBR.
$pat = 'Session: .* initialized by client DISM|Exec: Processing started|Perf: Doqe|Stage chain complete|InstallUninstallChain complete|Exec: Processing complete|RollupFix~31bf3856ad364e35~amd64~~20348\.707|Startup:|Mark session as corrupt'

Section 'MILESTONES (all CBS*.log, first 400 matches)'
$hits = @()
foreach ($l in $logs) {
    $hits += Select-String -Path $l.FullName -Pattern $pat -ErrorAction SilentlyContinue
}
Say ("match_count={0}" -f $hits.Count)
foreach ($h in ($hits | Sort-Object { $_.Line -replace '^\d{4}-\d{2}-\d{2} ', '' } | Select-Object -First 400)) {
    Say ("{0}: {1}" -f (Split-Path $h.Path -Leaf), $h.Line.Trim())
}

Section 'ROLLUPFIX LINES (last 120)'
$rf = @()
foreach ($l in $logs) {
    $rf += Select-String -Path $l.FullName -Pattern 'RollupFix|Package_for_RollupFix' -ErrorAction SilentlyContinue
}
Say ("rollupfix_match_count={0}" -f $rf.Count)
foreach ($h in ($rf | Select-Object -Last 120)) { Say $h.Line.Trim() }

Section 'ERROR LINES (last 3000 lines of CBS.log, 60 shown)'
$cbs = 'C:\Windows\Logs\CBS\CBS.log'
if (Test-Path $cbs) {
    Get-Content $cbs -Tail 3000 |
        Select-String -Pattern 'Error|0x8|Failed|corrupt' |
        Select-Object -Last 60 | ForEach-Object { Say $_.Line }
}

Section 'PACKAGE STATE'
foreach ($p in @(Get-WindowsPackage -Online -ErrorAction SilentlyContinue |
        Where-Object { $_.PackageName -like '*RollupFix*' -or $_.PackageName -like '*ServicingStack*' })) {
    Say ("{0} state={1}" -f $p.PackageName, $p.PackageState)
}

$out = "C:\lab\export\2C-dc01-cbs-baseline-$Kb.txt"
$report | Set-Content -Path $out -Encoding UTF8
Say "WROTE $out"

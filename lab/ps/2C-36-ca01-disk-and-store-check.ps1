<#
2C-36-ca01-disk-and-store-check.ps1
Wave 2C-rest: after ScanHealth hung in CheckCsi with zero TiWorker CPU, test the
two remaining families of cause separately:
  - the volume/NTFS (chkdsk /scan, read-only)
  - the ability to read WinSxS at all (recursive enumeration + manifest read
    with timing, which is what CheckCsi does first)

Read-only. Writes C:\lab\logs\2C-diskcheck.log and
C:\lab\export\2C-ca01-diskcheck.txt

Run as SYSTEM (2C-91) because chkdsk needs it; it also keeps guestcontrol free.
#>

$ErrorActionPreference = 'Continue'
$logDir = 'C:\lab\logs'
New-Item -ItemType Directory -Force -Path $logDir, 'C:\lab\export' | Out-Null
$log = Join-Path $logDir '2C-diskcheck.log'
$report = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $report.Add($s); Write-Host $s; Add-Content -Path $log -Value ("{0} {1}" -f (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'), $s) }
function Section { param([string]$s) Say ''; Say "=== $s ===" }

Set-Content -Path $log -Value "2C diskcheck host=$env:COMPUTERNAME start=$(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')"
Section 'HOST'
Say ("host={0} time={1}" -f $env:COMPUTERNAME, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
Get-PSDrive C | ForEach-Object { Say ("c_free_gb={0:N1}" -f ($_.Free/1GB)) }

Section 'VOLUME'
Get-Volume -DriveLetter C | ForEach-Object { Say ("fs={0} health={1} size_gb={2:N1}" -f $_.FileSystem, $_.HealthStatus, ($_.Size/1GB)) }

Section 'EVENT 55 / 98 / 129 / 153 (NTFS corruption and disk errors, last 100)'
try {
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Ntfs';
            Id = 55, 98, 129, 130, 140; StartTime = (Get-Date).AddDays(-3) } -ErrorAction Stop)
    Say ("ntfs_event_count={0}" -f $ev.Count)
    foreach ($e in ($ev | Sort-Object TimeCreated | Select-Object -Last 40)) {
        Say ("id={0} time={1} {2}" -f $e.Id, $e.TimeCreated.ToString('dd/MM/yyyy HH:mm:ss'), (($e.Message -replace "`r?`n", ' ')))
    }
} catch { Say ("ntfs_event_note={0}" -f $_.Exception.Message) }
try {
    $dsk = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'disk';
            StartTime = (Get-Date).AddDays(-3) } -ErrorAction Stop)
    Say ("disk_provider_events={0}" -f $dsk.Count)
    foreach ($e in ($dsk | Sort-Object TimeCreated | Select-Object -Last 20)) {
        Say ("id={0} time={1} {2}" -f $e.Id, $e.TimeCreated.ToString('dd/MM/yyyy HH:mm:ss'), (($e.Message -replace "`r?`n", ' ')))
    }
} catch { Say ("disk_provider_note={0}" -f $_.Exception.Message) }

Section 'CHKDSK /SCAN (read-only, online)'
$sw = [Diagnostics.Stopwatch]::StartNew()
$out = & "$env:SystemRoot\System32\chkdsk.exe" C: /scan 2>&1
$sw.Stop()
foreach ($l in $out) { Say ("| " + ($l -replace "`r", '')) }
Say ("chkdsk_exit={0} seconds={1:N0}" -f $LASTEXITCODE, $sw.Elapsed.TotalSeconds)

Section 'WINSXS READ TEST (what CheckCsi does first: enumerate and hash-read)'
$sw = [Diagnostics.Stopwatch]::StartNew()
$dirs = @(Get-ChildItem 'C:\Windows\WinSxS' -Directory -ErrorAction SilentlyContinue)
Say ("winsxs_top_dirs={0} seconds={1:N1}" -f $dirs.Count, $sw.Elapsed.TotalSeconds)
$sw.Restart()
$files = @(Get-ChildItem 'C:\Windows\WinSxS\Manifests' -Filter '*.manifest' -File -ErrorAction SilentlyContinue)
Say ("manifest_count={0} seconds={1:N1}" -f $files.Count, $sw.Elapsed.TotalSeconds)
$sw.Restart()
$total = 0; $errs = 0; $n = 0
foreach ($f in ($files | Select-Object -First 500)) {
    $n++
    try { $total += (Get-Content $f.FullName -Raw -ErrorAction Stop).Length } catch { $errs++ }
}
Say ("manifests_read={0} bytes={1} read_errors={2} seconds={3:N1}" -f $n, $total, $errs, $sw.Elapsed.TotalSeconds)
$sw.Restart()
$all = @(Get-ChildItem 'C:\Windows\WinSxS' -Recurse -File -ErrorAction SilentlyContinue)
Say ("winsxs_files={0} full_enum_seconds={1:N1}" -f $all.Count, $sw.Elapsed.TotalSeconds)

Section 'SERVICING STACK DLL'
Say ("wcp_version={0}" -f (Get-Item 'C:\Windows\System32\wcp.dll').VersionInfo.FileVersion)
foreach ($f in @('C:\Windows\WinSxS\pending.xml')) { Say ("pending_xml={0}" -f (Test-Path $f)) }
$cbsKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing'
Say ("ExecuteState={0}" -f (Get-ItemProperty $cbsKey -Name ExecuteState -ErrorAction SilentlyContinue).ExecuteState)
Say ("RebootPending={0} PackagesPending={1}" -f (Test-Path "$cbsKey\RebootPending"), (Test-Path "$cbsKey\PackagesPending"))

$report | Set-Content -Path 'C:\lab\export\2C-ca01-diskcheck.txt' -Encoding UTF8
Say 'WROTE C:\lab\export\2C-ca01-diskcheck.txt'

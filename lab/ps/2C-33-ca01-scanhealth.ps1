<#
2C-33-ca01-scanhealth.ps1
Wave 2C-rest, fix-plan step 1: real component store scan (not /CheckHealth) and,
if the store is repairable, RestoreHealth from the Server 2022 evaluation ISO's
install.wim.

Run as SYSTEM (2C-91) so no guestcontrol session is held across the 20 to 60
minutes the scan takes. Writes a progress log and a final result line:

  C:\lab\logs\2C-scanhealth.log      one line per stage plus the DISM output
  C:\lab\logs\2C-scanhealth-result.txt

Parameters:
  -Mode scan|repair   scan = /ScanHealth only; repair = /RestoreHealth /Source:wim
  -Index              install.wim index for the source (2 = Standard Desktop Experience)

If the scan reports no corruption, the script stops there (scan mode) and the
caller goes straight to the servicing step.
#>

param(
    [ValidateSet('scan', 'repair')][string]$Mode = 'scan',
    [int]$Index = 2,
    [string]$SourceWim = 'D:\sources\install.wim'
)

$ErrorActionPreference = 'Continue'
$logDir = 'C:\lab\logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log = Join-Path $logDir '2C-scanhealth.log'
$res = Join-Path $logDir '2C-scanhealth-result.txt'
function Log { param([string]$s) $line = "{0} {1}" -f (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'), $s; Add-Content -Path $log -Value $line; Write-Host $line }

Set-Content -Path $log -Value "2C scanhealth mode=$Mode host=$env:COMPUTERNAME start=$(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')"
Remove-Item $res -Force -ErrorAction SilentlyContinue
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
Log ("ubr_before={0}.{1}" -f $cv.CurrentBuildNumber, $cv.UBR)
Get-PSDrive C | ForEach-Object { Log ("c_free_gb={0:N1}" -f ($_.Free/1GB)) }

$dism = "$env:SystemRoot\System32\dism.exe"
$dismLog = Join-Path $logDir 'dism-scanhealth.log'

# watcher in its own process, stopped by a stop file (same shape as 2C-34)
$wtag = "$Tag-$Mode"
$watchScript = 'C:\lab\2C-35-watch-servicing.ps1'
$watchProc = $null
if (Test-Path $watchScript) {
    $watchProc = Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
        -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $watchScript,
            '-Tag', $wtag, '-Scratch', 'C:\scratch') -PassThru -WindowStyle Hidden
    Log "watcher_pid=$($watchProc.Id) log=C:\lab\logs\watch-$wtag.log"
} else { Log 'watcher script missing' }
New-Item -ItemType Directory -Force -Path 'C:\scratch' | Out-Null

function Invoke-Dism {
    param([string[]]$DismArgs)
    Log ("dism " + ($DismArgs -join ' '))
    $out = & $dism @DismArgs 2>&1
    foreach ($l in $out) { Log ("| " + ($l -replace "`r", '')) }
    return $LASTEXITCODE
}

if ($Mode -eq 'scan') {
    $rc = Invoke-Dism @('/Online', '/Cleanup-Image', '/ScanHealth', "/LogPath:$dismLog", '/LogLevel:4')
    Log "scan_exit=$rc"
    New-Item -ItemType File -Force -Path "$logDir\watch-$wtag.stop" | Out-Null
    Start-Sleep -Seconds 3
    if ($watchProc -and -not $watchProc.HasExited) { Stop-Process -Id $watchProc.Id -Force -ErrorAction SilentlyContinue }
    $tail = (& $dism /Online /Cleanup-Image /CheckHealth 2>&1) -join ' '
    Log ("checkhealth_exit=$LASTEXITCODE out=" + ($tail -replace "`r?`n", ' '))
    if ($tail -match 'No component store corruption detected') { $verdict = 'HEALTHY' }
    elseif ($tail -match 'repairable') { $verdict = 'REPAIRABLE' }
    else { $verdict = 'UNKNOWN' }
    Log ("verdict=$verdict")
} else {
    $rc = Invoke-Dism @('/Online', '/Cleanup-Image', '/RestoreHealth', "/Source:wim:$SourceWim`:$Index", '/LimitAccess', "/LogPath:$dismLog", '/LogLevel:4')
    Log "restore_exit=$rc"
    $tail = (& $dism /Online /Cleanup-Image /ScanHealth 2>&1) -join ' '
    Log ("post_scan_exit=$LASTEXITCODE out=" + ($tail -replace "`r?`n", ' '))
    if ($tail -match 'No component store corruption detected') { $verdict = 'REPAIRED_OK' } else { $verdict = 'STILL_BAD' }
    Log ("verdict=$verdict")
}

# Corruption / repair lines from CBS, the proof the plan asks for
$cbs = 'C:\Windows\Logs\CBS\CBS.log'
if (Test-Path $cbs) {
    Log '--- cbs corrupt/repair lines (last 400 matches) ---'
    Get-Content $cbs -Tail 20000 |
        Select-String -Pattern 'CorruptManifest|Corrupt|Repair|RestoreHealth|Cannot repair|payload' |
        Select-Object -Last 400 | ForEach-Object { Log ("| " + $_.Line) }
}

'{0} verdict={1} exit={2}' -f (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'), $verdict, $rc | Set-Content -Path $res
Log "RESULT=$verdict"

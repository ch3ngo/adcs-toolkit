<#
2C-34-servicing-install.ps1
Wave 2C-rest: instrumented servicing install, one package per run.

Differs from 2C-10 by design, per the CA01 fix plan:
  - one package per invocation (-Stage ssu | lcu), so a combined SSU+LCU pass
    cannot be the variable
  - expands the .msu itself when given -Msu (cached: skips if the CAB is there)
  - a scratch directory on C: (-ScratchDir)
  - DISM /LogLevel:4 and an explicit /LogPath
  - the one-line-per-minute watcher (2C-35) started before DISM and stopped after
  - CBS log size and the package state recorded before and after
  - reboot with shutdown.exe plus Restart-Computer as a fallback (the build log
    shows shutdown.exe can wedge under guestcontrol, Stop-Computer/Restart-Computer
    is the reliable path)

Parameters:
  -Kb        KB number, log naming
  -Stage     ssu | lcu
  -Msu       .msu file name in C:\lab\updates (preferred)
  -Cab       full path of the .cab (used when the CABs are already expanded)
  -Tag       branch tag
  -NoReboot  do not reboot on success

Logs: C:\lab\logs\2C-svc-<Kb>-<Stage>.log   (result line INSTALL_RESULT=)
      C:\lab\logs\watch-<Tag>-<Stage>.log
      C:\lab\logs\dism-<Kb>-<Stage>.log
#>

param(
    [Parameter(Mandatory = $true)][string]$Kb,
    [Parameter(Mandatory = $true)][ValidateSet('ssu', 'lcu')][string]$Stage,
    [string]$Msu = '',
    [string]$Cab = '',
    [string]$Tag = 'branch',
    [switch]$NoReboot
)

$ErrorActionPreference = 'Continue'
$logDir = 'C:\lab\logs'
$updDir = 'C:\lab\updates'
$scratch = 'C:\scratch'
New-Item -ItemType Directory -Force -Path $logDir, $scratch, $updDir | Out-Null
$log = Join-Path $logDir "2C-svc-$Kb-$Stage.log"
function Log { param([string]$s) $line = "{0} {1}" -f (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'), $s; Add-Content -Path $log -Value $line; Write-Host $line }

Remove-Item $log -Force -ErrorAction SilentlyContinue
Set-Content -Path $log -Value "2C servicing $Kb stage=$Stage tag=$Tag host=$env:COMPUTERNAME"

# --- resolve the CAB: expand the .msu when needed ---
$expandDir = Join-Path $updDir "expand-$Kb"
if (-not $Cab) {
    if (-not $Msu) { Log 'INSTALL_RESULT=FAIL reason=no_msu_or_cab'; exit 1 }
    $msuPath = Join-Path $updDir $Msu
    if (-not (Test-Path $msuPath)) { Log "INSTALL_RESULT=FAIL reason=msu_missing path=$msuPath"; exit 1 }
    New-Item -ItemType Directory -Force -Path $expandDir | Out-Null
    if ($Stage -eq 'ssu') { $want = 'SSU-*.cab' } else { $want = 'Windows10-*.cab' }
    $have = @(Get-ChildItem $expandDir -Filter $want -ErrorAction SilentlyContinue)
    if ($have.Count -eq 0) {
        Log ("expanding {0} ({1:N1} MB) to {2}" -f $Msu, ((Get-Item $msuPath).Length/1MB), $expandDir)
        & "$env:SystemRoot\System32\expand.exe" -F:* $msuPath $expandDir | Out-Null
        Log "expand_exit=$LASTEXITCODE"
    } else { Log 'expand_cached=yes' }
    if ($Stage -eq 'ssu') {
        $pick = @(Get-ChildItem $expandDir -Filter 'SSU-*.cab' | Sort-Object Name -Descending | Select-Object -First 1)
    } else {
        $pick = @(Get-ChildItem $expandDir -Filter '*.cab' |
            Where-Object { $_.Name -notlike 'SSU-*' -and $_.Name -notlike 'WSUSSCAN*' } |
            Sort-Object Length -Descending | Select-Object -First 1)
    }
    if ($pick.Count -eq 0) { Log "INSTALL_RESULT=FAIL reason=cab_not_found_in $expandDir"; exit 1 }
    $Cab = $pick[0].FullName
}
Log "cab=$Cab"
if (-not (Test-Path $Cab)) { Log "INSTALL_RESULT=FAIL reason=cab_missing"; exit 1 }
Log ("cab_size_mb={0:N1}" -f ((Get-Item $Cab).Length / 1MB))

$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
Log ("ubr_before={0}.{1}" -f $cv.CurrentBuildNumber, $cv.UBR)
Get-PSDrive C | ForEach-Object { Log ("c_free_gb_before={0:N1}" -f ($_.Free/1GB)) }
$cbsKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing'
Log ("reboot_pending_before={0}" -f (Test-Path "$cbsKey\RebootPending"))
foreach ($p in @(Get-WindowsPackage -Online -ErrorAction SilentlyContinue |
        Where-Object { $_.PackageName -like '*ServicingStack*' -or $_.PackageName -like '*RollupFix*' })) {
    Log ("pkg {0} state={1}" -f $p.PackageName, $p.PackageState)
}

$cbs = 'C:\Windows\Logs\CBS\CBS.log'
if (Test-Path $cbs) {
    Log ("cbs_size_mb_before={0:N1}" -f ((Get-Item $cbs).Length/1MB))
    Copy-Item $cbs "$logDir\CBS-before-$Kb-$Stage.log" -Force -ErrorAction SilentlyContinue
}

# --- watcher in its own process, stopped by a stop file ---
$wtag = "$Tag-$Stage"
$watchScript = 'C:\lab\2C-35-watch-servicing.ps1'
$watchProc = $null
if (Test-Path $watchScript) {
    $watchProc = Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
        -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $watchScript,
            '-Tag', $wtag, '-Scratch', $scratch) -PassThru -WindowStyle Hidden
    Log "watcher_pid=$($watchProc.Id) log=C:\lab\logs\watch-$wtag.log"
} else { Log 'watcher script missing, continuing without it' }

$dismLog = Join-Path $logDir "dism-$Kb-$Stage.log"
Log "dism /Online /Add-Package /PackagePath:$Cab /NoRestart /ScratchDir:$scratch /LogPath:$dismLog /LogLevel:4"
$out = & "$env:SystemRoot\System32\dism.exe" /Online /Add-Package /PackagePath:$Cab /NoRestart `
    /ScratchDir:$scratch /LogPath:$dismLog /LogLevel:4 2>&1
$code = $LASTEXITCODE
foreach ($l in $out) { Log ("| " + ($l -replace "`r", '')) }
Log "dism_exit=$code"

New-Item -ItemType File -Force -Path "$logDir\watch-$wtag.stop" | Out-Null
Start-Sleep -Seconds 3
if ($watchProc -and -not $watchProc.HasExited) { Stop-Process -Id $watchProc.Id -Force -ErrorAction SilentlyContinue }
if (Test-Path $cbs) { Log ("cbs_size_mb_after={0:N1}" -f ((Get-Item $cbs).Length/1MB)) }
Get-PSDrive C | ForEach-Object { Log ("c_free_gb_after={0:N1}" -f ($_.Free/1GB)) }
foreach ($p in @(Get-WindowsPackage -Online -ErrorAction SilentlyContinue |
        Where-Object { $_.PackageName -like '*ServicingStack*' -or $_.PackageName -like '*RollupFix*' })) {
    Log ("pkg_after {0} state={1}" -f $p.PackageName, $p.PackageState)
}

if ($code -in @(0, 3010, 2359302)) {
    Log "INSTALL_RESULT=OK code=$code stage=$Stage"
    if (-not $NoReboot) {
        Log 'rebooting'
        & "$env:SystemRoot\System32\shutdown.exe" /r /t 20 /f /d p:2:4 /c "2C $Kb $Stage installed" 2>&1 | ForEach-Object { Log $_ }
        Start-Sleep -Seconds 8
        Restart-Computer -Force -ErrorAction SilentlyContinue
    }
    exit 0
} else {
    Log "INSTALL_RESULT=FAIL code=$code stage=$Stage"
    exit 1
}

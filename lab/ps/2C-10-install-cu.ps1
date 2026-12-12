<#
2C-10-install-cu.ps1
Wave 2C cumulative update installer. Runs as SYSTEM from a scheduled task so no
guestcontrol session is held across the long install (see Wave 2B gotcha).

It writes a result log, and on success reboots the guest. The caller polls the
log and then waits for the guest to come back and report the expected UBR.

Parameters:
  -Msu        file name only, expected in C:\lab\updates
  -Kb         KB number for the log name, e.g. KB5044281
  -ExpectedUbr expected UBR after the reboot (for the log only)
  -Sha256     optional expected SHA256 of the .msu
  -Method     wusa (default) or dism (documented alternative)
  -Tag        branch tag for the log

Exit codes treated as success: 0, 3010 (reboot required), 2359302 (already
installed). Everything else is a failure and no reboot is scheduled.
#>

param(
    [Parameter(Mandatory = $true)][string]$Msu,
    [Parameter(Mandatory = $true)][string]$Kb,
    [int]$ExpectedUbr = 0,
    [string]$Sha256 = '',
    [ValidateSet('wusa', 'dism')][string]$Method = 'wusa',
    [string]$Tag = 'branch'
)

$ErrorActionPreference = 'Continue'
$logDir = 'C:\lab\logs'
$updDir = 'C:\lab\updates'
New-Item -ItemType Directory -Force -Path $logDir, $updDir | Out-Null
$log = Join-Path $logDir "2C-install-$Kb.log"
function Log { param([string]$s) $line = "{0} {1}" -f (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'), $s; Add-Content -Path $log -Value $line; Write-Host $line }

Set-Content -Path $log -Value "2C install $Kb tag=$Tag host=$env:COMPUTERNAME"
Log "start method=$Method msu=$Msu expected_ubr=$ExpectedUbr"

$path = Join-Path $updDir $Msu
if (-not (Test-Path $path)) {
    Log "INSTALL_RESULT=FAIL reason=msu_missing path=$path"
    exit 1
}
$sizeMb = [math]::Round((Get-Item $path).Length / 1MB, 1)
Log "msu_present size_mb=$sizeMb"

if ($Sha256) {
    Log 'hashing...'
    $h = (Get-FileHash -Path $path -Algorithm SHA256).Hash.ToLower()
    Log "sha256=$h"
    if ($h -ne $Sha256.ToLower()) {
        Log "INSTALL_RESULT=FAIL reason=sha256_mismatch expected=$Sha256"
        exit 1
    }
    Log 'sha256_ok'
}

$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
Log ("ubr_before={0}.{1}" -f $cv.CurrentBuildNumber, $cv.UBR)

function Invoke-Wusa {
    Log "running wusa /quiet /norestart $path"
    $p = Start-Process -FilePath "$env:SystemRoot\System32\wusa.exe" `
        -ArgumentList @($path, '/quiet', '/norestart') -Wait -PassThru -NoNewWindow
    return $p.ExitCode
}

function Invoke-Dism {
    $work = Join-Path $updDir "expand-$Kb"
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    Log "expanding $path to $work"
    & "$env:SystemRoot\System32\expand.exe" -F:* $path $work | Out-Null
    $ssu = @(Get-ChildItem $work -Filter 'SSU-*.cab' -ErrorAction SilentlyContinue | Sort-Object Name -Descending)
    # WSUSSCAN.cab is metadata, not a package; adding it makes DISM fail.
    $lcu = @(Get-ChildItem $work -Filter '*.cab' -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notlike 'SSU-*' -and $_.Name -notlike 'WSUSSCAN*' })
    Log ("dism packages ssu={0} lcu={1}" -f $ssu.Count, $lcu.Count)
    $rc = 0
    foreach ($pkg in @($ssu + $lcu)) {
        Log "dism add-package $($pkg.Name)"
        & "$env:SystemRoot\System32\dism.exe" /Online /Add-Package /PackagePath:$($pkg.FullName) /NoRestart | ForEach-Object { Log $_ }
        $code = $LASTEXITCODE
        Log "dism_exit=$code pkg=$($pkg.Name)"
        if ($code -ne 0 -and $code -ne 3010) { $rc = $code }
    }
    if ($rc -eq 0) { return 3010 } else { return $rc }
}

if ($Method -eq 'wusa') { $code = Invoke-Wusa } else { $code = Invoke-Dism }
Log "exit_code=$code"

if ($code -in @(0, 3010, 2359302)) {
    $cv2 = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    Log ("ubr_after_install_no_reboot={0}.{1}" -f $cv2.CurrentBuildNumber, $cv2.UBR)
    Log "INSTALL_RESULT=OK code=$code"
    Log 'rebooting in 20 seconds'
    & "$env:SystemRoot\System32\shutdown.exe" /r /t 20 /f /d p:2:4 /c "2C $Kb installed"
    exit 0
} else {
    Log "INSTALL_RESULT=FAIL code=$code"
    exit 1
}

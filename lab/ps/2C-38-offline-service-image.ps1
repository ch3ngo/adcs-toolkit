<#
2C-38-offline-service-image.ps1
Wave 2C-rest: service an offline Windows image from a running member server.

This is the fix-plan step 4 variant: CA01's disk attached to SRV01 as a second
disk, serviced with DISM /Image from a host whose DISM matches the image build
(20348.587), instead of the RTM DISM in WinRE.

Each stage is one DISM invocation, all output and the exit code logged, with a
duration. Nothing is guessed: the caller reads the log and the exit code.

Parameters:
  -Image   offline Windows volume root, e.g. G:\
  -Stage   ssu | lcu | health
  -CabDir  directory holding the expanded CABs
  -Kb      KB number for the CAB name and log names
#>

param(
    [Parameter(Mandatory = $true)][string]$Image,
    [Parameter(Mandatory = $true)][ValidateSet('ssu', 'lcu', 'health')][string]$Stage,
    [string]$CabDir = 'C:\lab\updates\expand-KB5013944',
    [string]$Kb = 'KB5013944'
)

$ErrorActionPreference = 'Continue'
$logDir = 'C:\lab\logs'
New-Item -ItemType Directory -Force -Path $logDir, 'C:\scratch', 'C:\lab\export' | Out-Null
$log = Join-Path $logDir "2C-offline-$Stage.log"
function Log { param([string]$s) $line = "{0} {1}" -f (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'), $s; Add-Content -Path $log -Value $line; Write-Host $line }

Remove-Item $log -Force -ErrorAction SilentlyContinue
Set-Content -Path $log -Value "2C offline service image=$Image stage=$Stage host=$env:COMPUTERNAME"
Log ("dism_version=" + ((& "$env:SystemRoot\System32\dism.exe" /version) -join ' '))
Log ("image_version_dir=" + (Get-Content (Join-Path $Image 'Windows\System32\config\SYSTEM') -TotalCount 0 -ErrorAction SilentlyContinue))
$nt = Join-Path $Image 'Windows\System32\ntoskrnl.exe'
if (Test-Path $nt) { Log ("image_ntoskrnl_version=" + (Get-Item $nt).VersionInfo.FileVersion) }

$dismLog = Join-Path $logDir "dism-offline-$Stage.log"
$sw = [Diagnostics.Stopwatch]::StartNew()

if ($Stage -eq 'health') {
    Log "dism /Image:$Image /Cleanup-Image /CheckHealth"
    $out = & "$env:SystemRoot\System32\dism.exe" /Image:$Image /Cleanup-Image /CheckHealth /LogPath:$dismLog /LogLevel:4 2>&1
} else {
    if ($Stage -eq 'ssu') {
        $cab = @(Get-ChildItem $CabDir -Filter 'SSU-*.cab' | Sort-Object Name -Descending | Select-Object -First 1)
    } else {
        $cab = @(Get-ChildItem $CabDir -Filter '*.cab' |
            Where-Object { $_.Name -notlike 'SSU-*' -and $_.Name -notlike 'WSUSSCAN*' } |
            Sort-Object Length -Descending | Select-Object -First 1)
    }
    if ($cab.Count -eq 0) { Log "CAB_NOT_FOUND dir=$CabDir"; exit 2 }
    Log ("cab=" + $cab[0].FullName + " size_mb=" + [math]::Round($cab[0].Length/1MB,1))
    Log "dism /Image:$Image /Add-Package /PackagePath:<cab> /ScratchDir:C:\scratch"
    $out = & "$env:SystemRoot\System32\dism.exe" /Image:$Image /Add-Package /PackagePath:$($cab[0].FullName) `
        /ScratchDir:C:\scratch /LogPath:$dismLog /LogLevel:4 /NoRestart 2>&1
}
$code = $LASTEXITCODE
$sw.Stop()
foreach ($l in $out) { Log ("| " + ($l -replace "`r", '')) }
Log ("exit={0} minutes={1:N1}" -f $code, $sw.Elapsed.TotalMinutes)

Log '--- package state after ---'
$out2 = & "$env:SystemRoot\System32\dism.exe" /Image:$Image /Get-Packages 2>&1
foreach ($l in $out2) { if ($l -match 'ServicingStack|RollupFix|^Package Identity|State :') { Log ("| " + $l) } }

Log ("RESULT={0} exit={1}" -f $(if ($code -in @(0, 3010)) { 'OK' } else { 'FAIL' }), $code)
"{0} stage={1} exit={2} result={3}" -f (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'), $Stage, $code, $(if ($code -in @(0,3010)) { 'OK' } else { 'FAIL' }) |
    Set-Content -Path (Join-Path 'C:\lab\export' "2C-offline-$Stage-result.txt")

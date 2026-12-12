<#
run-wrapped.ps1 - launcher for scheduled-task based guest scripts.
  -Script C:\lab\X.ps1
Reads the side file C:\lab\X.ps1.args (written by w3e/gcasync.sh) for the
arguments, runs the target under Start-Transcript so the console output lands in
C:\lab\logs\X.log, and appends WRAPPER_DONE with the exit status.
#>
param([Parameter(Mandatory = $true)][string]$Script)

$base = [System.IO.Path]::GetFileNameWithoutExtension($Script)
$logDir = 'C:\lab\logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log = Join-Path $logDir ($base + '.log')
Remove-Item $log -ErrorAction SilentlyContinue
Start-Transcript -Path $log -Force | Out-Null
$code = 0
try {
    $argFile = "$Script.args"
    if (Test-Path $argFile) {
        # -Raw on an empty file returns $null; .Trim() on it throws and kills
        # the whole run before the target script starts (hit 03/12/2026).
        $argsRaw = Get-Content -Path $argFile -Raw
        if ($null -eq $argsRaw) { $argsRaw = '' } else { $argsRaw = $argsRaw.Trim() }
        if ($argsRaw -ne '') { Invoke-Expression ("& '{0}' {1}" -f $Script, $argsRaw) }
        else { & $Script }
    } else {
        & $Script
    }
} catch {
    Write-Host "WRAPPER_ERROR: $_"
    $code = 1
}
Write-Host "WRAPPER_DONE exit=$code"
Stop-Transcript | Out-Null
exit $code

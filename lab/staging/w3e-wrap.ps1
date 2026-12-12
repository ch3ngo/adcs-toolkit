<#
run-wrapped.ps1 - launcher for scheduled-task based guest scripts.
  -Script C:\lab\X.ps1 [-ScriptArgs "-Label a -Value 1"]
Runs the target under Start-Transcript so the full console output lands in
C:\lab\logs\<script base>.log, and appends a DONE marker with the exit status.
#>
param(
    [Parameter(Mandatory = $true)][string]$Script,
    [string]$ScriptArgs = ''
)

$base = [System.IO.Path]::GetFileNameWithoutExtension($Script)
$logDir = 'C:\lab\logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log = Join-Path $logDir ($base + '.log')
Remove-Item $log -ErrorAction SilentlyContinue
Start-Transcript -Path $log -Force | Out-Null
$code = 0
try {
    if ($ScriptArgs -ne '') {
        & $Script @([string[]]($ScriptArgs -split '\s+'))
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

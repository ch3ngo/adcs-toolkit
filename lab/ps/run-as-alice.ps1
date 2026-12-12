<#
run-as-alice.ps1
Run a script as LAB\alice with a normal (non-elevated) token from an
Administrator guest session, capture stdout/stderr. Used instead of a scheduled
task because LAB\alice has no "Log on as batch job" right on this build, so the
schtasks route never starts.
  -Script C:\lab\X.ps1 [-ScriptArgs '-A 1 -B 2']
#>
param([Parameter(Mandatory)][string]$Script, [string]$ScriptArgs = '')
$ErrorActionPreference = 'Stop'
if (-not (Test-Path $Script)) { throw "script not found: $Script" }
$sec = ConvertTo-SecureString 'P@ssw0rd-alice' -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential('LAB\alice', $sec)
$base = [IO.Path]::GetFileNameWithoutExtension($Script)
$out = "C:\lab\logs\$base.out"
$err = "C:\lab\logs\$base.err"
Remove-Item $out, $err -ErrorAction SilentlyContinue
$argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $Script)
if ($ScriptArgs) { $argList += $ScriptArgs.Split(' ') }
$p = Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
    -Credential $cred -ArgumentList $argList -WorkingDirectory 'C:\lab' `
    -RedirectStandardOutput $out -RedirectStandardError $err -PassThru -Wait
Write-Host ("exit={0}" -f $p.ExitCode)
if (Test-Path $out) { Get-Content $out }
if ((Test-Path $err) -and (Get-Item $err).Length -gt 0) { Write-Host '--- stderr ---'; Get-Content $err }
Write-Host 'RUN_AS_ALICE_DONE'

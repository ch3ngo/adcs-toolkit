<#
w3b10-50-run-as.ps1
Generalized run-as wrapper (from ps/run-as-alice.ps1): run a script as a
domain user with a normal token, capture stdout/stderr.
  -User alice -Password P@ssw0rd-alice -Script C:\lab\X.ps1 [-ScriptArgs '-A 1']
#>
param(
    [Parameter(Mandatory)][string]$User,
    [Parameter(Mandatory)][string]$Password,
    [Parameter(Mandatory)][string]$Script,
    [string]$ScriptArgs = ''
)
$ErrorActionPreference = 'Stop'
if (-not (Test-Path $Script)) { throw "script not found: $Script" }
$sec = ConvertTo-SecureString $Password -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential("LAB\$User", $sec)
$base = [IO.Path]::GetFileNameWithoutExtension($Script)
$out = "C:\lab\logs\$base-$User.out"
$err = "C:\lab\logs\$base-$User.err"
Remove-Item $out, $err -ErrorAction SilentlyContinue
$argList = @('-NoProfile','-ExecutionPolicy','Bypass','-File', $Script)
if ($ScriptArgs) { $argList += $ScriptArgs.Split(' ') }
$p = Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
    -Credential $cred -ArgumentList $argList -WorkingDirectory 'C:\lab' `
    -RedirectStandardOutput $out -RedirectStandardError $err -PassThru -Wait
Write-Output ("exit={0}" -f $p.ExitCode)
if (Test-Path $out) { Get-Content $out }
if ((Test-Path $err) -and (Get-Item $err).Length -gt 0) { Write-Output '--- stderr ---'; Get-Content $err }
Write-Output 'RUN_AS_DONE'

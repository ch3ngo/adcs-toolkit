<#
W3B-06d-srv01-esc4-proof-control.ps1
Wave 3 block 2: control for the ESC4 Windows proof.

The harness runs as SRV01's local Administrator, which has no domain identity.
This script purges the Kerberos cache and repeats the two share reads, so the
"after" listing in attack-windows-3.txt can only come from the imported
administrator ticket, not from an inherited or machine-account session.
#>

param([string]$Mac)

$ErrorActionPreference = 'Continue'
$log = 'C:\lab\w3\esc4\attack-windows-3-control.txt'
function T { param([string]$s) $s | Tee-Object -FilePath $log -Append }
"### ESC4 Windows proof control (no ticket), $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') local" | Set-Content -Path $log -Encoding UTF8

T '--- whoami ---'
(cmd /c "whoami 2>&1") | ForEach-Object { T "  $_" }
T '--- klist purge ---'
(klist purge 2>&1) | ForEach-Object { T "  $_" }
T '--- klist ---'
(klist 2>&1) | ForEach-Object { T "  $_" }
T ''
T '--- control 1: DC system share WITHOUT the ticket ---'
(cmd /c "dir \\dc01.lab.local\c$ 2>&1") | ForEach-Object { T "$_" }
T ''
T '--- control 2: NTDS directory WITHOUT the ticket ---'
(cmd /c "dir \\dc01.lab.local\c$\Windows\NTDS 2>&1") | ForEach-Object { T "$_" }
T ''
T '--- control 3: net group Domain Admins WITHOUT the ticket ---'
(cmd /c "net group \"Domain Admins\" /domain 2>&1") | ForEach-Object { T "$_" }
Write-Host 'RESULT: ESC4_CONTROL_DONE'

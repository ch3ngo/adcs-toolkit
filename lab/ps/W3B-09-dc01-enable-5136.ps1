<#
W3B-09-dc01-enable-5136.ps1
Wave 3 block 2: turn on Directory Service Changes auditing on DC01.

The baseline had only "Directory Service Access" (4662) audited on DC01, so
template and PKI-object changes produced no 5136 and the primary real-time
ESC4/ESC5 control was dead. This script records the prior state, enables the
subcategory (success and failure) and proves it with a read-back.

Writes C:\lab\export\events\audit-5136-before.txt and -after.txt.
#>

param([string]$Mac, [string]$OutDir = 'C:\lab\export\events')

$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

& auditpol /get /subcategory:"Directory Service Changes" 2>&1 |
    Set-Content -Path "$OutDir\audit-5136-before.txt" -Encoding UTF8
& auditpol /get /category:"DS Access" 2>&1 |
    Add-Content -Path "$OutDir\audit-5136-before.txt" -Encoding UTF8

& auditpol /set /subcategory:"Directory Service Changes" /success:enable /failure:enable 2>&1
& auditpol /get /subcategory:"Directory Service Changes" 2>&1 |
    Set-Content -Path "$OutDir\audit-5136-after.txt" -Encoding UTF8

Get-Content "$OutDir\audit-5136-before.txt" | Write-Host
Get-Content "$OutDir\audit-5136-after.txt" | Write-Host
Write-Host 'RESULT: AUDIT_5136_DONE'

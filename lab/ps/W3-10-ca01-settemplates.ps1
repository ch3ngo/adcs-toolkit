<#
W3-10-ca01-settemplates.ps1
Wave 3, Q5: exercise the certutil -SetCATemplates syntax on the CA and publish
the hand-built template with the documented "+<name>" form.

Must run as a domain account with write rights on the CA's AD object, which is
why the caller uses ps/91-start-as-domain.ps1 (LAB\Administrator).
#>

param(
    [string]$Mac,
    [string]$CAName = 'LAB-CA01-CA',
    [string]$Template = 'W3-Minimal'
)

$ErrorActionPreference = 'Continue'
$out = New-Object System.Collections.Generic.List[string]
function L { param([string]$s) $out.Add($s) }

L "=== W3-10 certutil -SetCATemplates on $env:COMPUTERNAME at $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') ==="
L "running as: $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)"

L '--- certutil -SetCATemplates (before) ---'
$before = & certutil -SetCATemplates 2>&1 | Out-String
L $before.Trim()

L "--- certutil -SetCATemplates +$Template ---"
$add = & certutil -SetCATemplates "+$Template" 2>&1 | Out-String
L $add.Trim()
L ("exit={0}" -f $LASTEXITCODE)

L '--- certutil -SetCATemplates (after) ---'
$after = & certutil -SetCATemplates 2>&1 | Out-String
L $after.Trim()

L '--- certutil -CATemplates (published template objects) ---'
L ((& certutil -CATemplates 2>&1 | Out-String).Trim())

$out | Set-Content -Path 'C:\lab\export\W3-10-settemplates.txt' -Encoding UTF8
$out | ForEach-Object { Write-Host $_ }
Write-Host 'RESULT: SETTEMPLATES_DONE'

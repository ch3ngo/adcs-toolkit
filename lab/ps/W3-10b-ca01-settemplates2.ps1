<#
W3-10b-ca01-settemplates2.ps1
Wave 3, Q5 follow-up: why does certutil -SetCATemplates +Name fail for the
hand-built template, and what does work?

Read-only apart from the publish attempts. Run as LAB\Administrator on CA01.
#>

param([string]$Mac, [string]$CAName = 'LAB-CA01-CA')

$ErrorActionPreference = 'Continue'
$out = New-Object System.Collections.Generic.List[string]
function L { param([string]$s) $out.Add($s); Write-Host $s }
function Try-Cmd {
    param([string]$Label, [string[]]$ArgList)
    L "--- $Label ---"
    L ("$ certutil " + ($ArgList -join ' '))
    $r = & certutil @ArgList 2>&1 | Out-String
    L $r.Trim()
    L ("exit={0}" -f $LASTEXITCODE)
    L ''
}

L "=== W3-10b on $env:COMPUTERNAME, $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') ==="
L "running as: $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)"
L ''

Try-Cmd 'add a template that is already published (name lookup control)' `
    @('-config', "$env:COMPUTERNAME\$CAName", '-SetCATemplates', '+W3-EKUConflict-A')
Try-Cmd 'add the hand-built template with -config' `
    @('-config', "$env:COMPUTERNAME\$CAName", '-SetCATemplates', '+W3-Minimal')
Try-Cmd 'add the hand-built template by display name' `
    @('-config', "$env:COMPUTERNAME\$CAName", '-SetCATemplates', '+W3-Minimal')
Try-Cmd 'published list after the attempts' @('-config', "$env:COMPUTERNAME\$CAName", '-CATemplates')

L '--- AD attribute certificateTemplates on the CA object (authoritative) ---'
$cfg = (Get-ADRootDSE).configurationNamingContext
$svcDn = "CN=$CAName,CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg"
$svc = Get-ADObject -Identity $svcDn -Properties certificateTemplates
L ("contains W3-Minimal: {0}" -f (@($svc.certificateTemplates) -contains 'W3-Minimal'))
L ("count={0}" -f @($svc.certificateTemplates).Count)

$out | Set-Content -Path 'C:\lab\export\W3-10b-settemplates.txt' -Encoding UTF8
Write-Host 'RESULT: SETTEMPLATES2_DONE'

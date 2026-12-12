<#
2A-04-ca-publish.ps1
Wave 2A: publish every ESC template on LAB-CA01-CA and prepare the ESC7
precondition (SubCA must exist in AD but NOT be published).

Runs as LAB\Administrator through ps/91-start-as-domain.ps1, because
certutil -SetCATemplates needs Enterprise/Domain Admin rights on the CA's
pKIEnrollmentService object; the guestcontrol session only has the local
Administrator.

certutil -SetCATemplates +<name> is additive and idempotent: adding a
template that is already published is a no-op, so the script is re-runnable.

Also captures the full published-template list and the CA registry security
descriptor for the evidence folder.
#>

param(
    [string]$CAName = 'LAB-CA01-CA'
)

$ErrorActionPreference = 'Continue'
$LogDir = 'C:\lab\logs'
$Export = 'C:\lab\export'
New-Item -ItemType Directory -Force -Path $LogDir, $Export | Out-Null

$templates = @(
    'ESC1-SAN','ESC2-AnyPurpose','ESC3-Agent','ESC3-Target','ESC4-Writable',
    'ESC9-NoSecExt','ESC13-IssuancePolicy','ESC15-V1ESS','ESC17-Web',
    'H1-Flags80','H2-NoPersist','H6-RenewalFlags',
    'ESC14-CNOnly','ESC14-Mail'
)

Write-Host "=== 2A-04-ca-publish on $env:COMPUTERNAME as $env:USERNAME ==="
& certutil -config "$env:COMPUTERNAME\$CAName" -getconfig 2>&1 | Select-Object -First 3 | ForEach-Object { "  $_" }

Write-Host '--- publishing templates ---'
foreach ($t in $templates) {
    $out = & certutil -config "$env:COMPUTERNAME\$CAName" -SetCATemplates "+$t" 2>&1
    $ok = ($out -join ' ') -match 'completed successfully|already'
    Write-Host ("  {0,-22} {1}" -f $t, $(if ($ok) { 'ok' } else { ($out -join ' ').Trim() }))
}

Write-Host '--- ESC7 precondition: SubCA must not be published ---'
$out = & certutil -config "$env:COMPUTERNAME\$CAName" -SetCATemplates "-SubCA" 2>&1
Write-Host ("  unpublish SubCA: {0}" -f (($out -join ' ').Trim()))

Write-Host '--- restarting Certificate Services ---'
Restart-Service certsvc -Force
Start-Sleep -Seconds 10
Write-Host "certsvc=$((Get-Service certsvc).Status)"

Write-Host '--- published templates (certutil -CATemplates) ---'
$cat = & certutil -config "$env:COMPUTERNAME\$CAName" -CATemplates 2>&1
$cat | ForEach-Object { "  $_" }
$cat | Out-File "$Export\2A-CATemplates.txt" -Encoding ASCII

Write-Host '--- CA registry state that matters for the ESC toggles ---'
foreach ($k in @('CA\InterfaceFlags','CA\AuditFilter','CA\Security')) {
    & certutil -getreg $k 2>&1 | ForEach-Object { "  $_" }
}
& certutil -getreg 'policy\EditFlags' 2>&1 | ForEach-Object { "  $_" }
& certutil -getreg 'policy\DisableExtensionList' 2>&1 | ForEach-Object { "  $_" }
& certutil -getreg 'policy\EditFlags' 2>&1 | Out-File "$Export\2A-CA-registry.txt" -Encoding ASCII

Write-Host '--- CA security descriptor as SDDL (for the ESC7 ACE check) ---'
try {
    $bytes = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$CAName" -Name Security).Security
    $sd = New-Object System.Security.AccessControl.CommonSecurityDescriptor($true, $false, $bytes, 0)
    Write-Host ("  " + $sd.Sddl)
    $sd.Sddl | Out-File "$Export\2A-CA-security-sddl.txt" -Encoding ASCII
} catch {
    Write-Host "  SDDL read failed: $_"
}

Write-Host "RESULT: PUBLISH_DONE"

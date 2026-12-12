<#
W3-02-ca01-enable-template-audit.ps1
Wave 3: enable the CA's template-load auditing so 4898/4899 fire.

State found at esc-full: EditFlags 0x31014E (3211598) has bit 0x40000
(EDITF_AUDITCERTTEMPLATELOAD is 0x800000 on some docs, 0x40000 in others; the
script prints the mask before and after so the post quotes the real value) and
AuditFilter 127.

Read-only apart from the two certutil -setreg writes and the service restart.
Every value is printed before and after.
#>

param(
    [string]$Mac,
    [string]$CAName = 'LAB-CA01-CA'
)

$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null
$out = New-Object System.Collections.Generic.List[string]
function L { param([string]$s) $out.Add($s) }

L "=== W3-02 template audit on $env:COMPUTERNAME at $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') ==="

L '--- CA policy EditFlags before ---'
$before = & certutil -getreg CA\EditFlags 2>&1 | Out-String
L $before.Trim()

L '--- CA policy AuditFilter before ---'
$afBefore = & certutil -getreg CA\AuditFilter 2>&1 | Out-String
L $afBefore.Trim()

L '--- setting EDITF_AUDITCERTTEMPLATELOAD ---'
$set = & certutil -setreg CA\EditFlags +EDITF_AUDITCERTTEMPLATELOAD 2>&1 | Out-String
L $set.Trim()
L "exit=$LASTEXITCODE"

L '--- setting AuditFilter 127 ---'
$af = & certutil -setreg CA\AuditFilter 127 2>&1 | Out-String
L $af.Trim()
L "exit=$LASTEXITCODE"

L '--- restarting CertSvc ---'
$r = Restart-Service CertSvc -Force -PassThru -ErrorAction Continue
Start-Sleep -Seconds 8
L ("service status = {0}" -f (Get-Service CertSvc).Status)

L '--- CA policy EditFlags after ---'
$after = & certutil -getreg CA\EditFlags 2>&1 | Out-String
L $after.Trim()
L '--- CA policy AuditFilter after ---'
$afAfter = & certutil -getreg CA\AuditFilter 2>&1 | Out-String
L $afAfter.Trim()

L '--- certutil -ping ---'
L ((& certutil -ping 2>&1 | Out-String).Trim())

$out | Set-Content -Path 'C:\lab\export\W3-02-ca-template-audit.txt' -Encoding UTF8
$out | ForEach-Object { Write-Host $_ }
Write-Host 'RESULT: TEMPLATE_AUDIT_DONE'

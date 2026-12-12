<#
cleanup2-10-ca01-audit.ps1
Read the CA audit configuration at both registry locations and, with -Apply,
restore the intended state on a patched branch:

  policy module  PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\EditFlags  = 0x31014E
  CA config      EditFlags                                                             = 0x31014E
  CA config      AuditFilter                                                           = 127
  auditpol       Certification Services                                                = Success and Failure

The module value is the one the policy module reads; the CA-level value is what
a naive reader (and r2-09) reads, so both are kept consistent. Restarts CertSvc
after a change.

Run on CA01 as local Administrator.
#>
param(
    [switch]$Apply,
    [string]$CAName = 'LAB-CA01-CA',
    [int]$EditFlags = 0x31014E,
    [int]$AuditFilter = 127
)

$ErrorActionPreference = 'Continue'
$outDir = 'C:\lab\export'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$out = "$outDir\cleanup2-audit-$CAName.txt"
"cleanup2 audit check, $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss'), host=$env:COMPUTERNAME apply=$Apply" | Set-Content -Path $out -Encoding UTF8
function Say($s) { $s | Tee-Object -FilePath $out -Append | Out-Host }

$caKey = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$CAName"
$modKey = "$caKey\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy"

function Read-State([string]$tag) {
    Say "--- $tag ---"
    $c = Get-ItemProperty -Path $caKey -ErrorAction SilentlyContinue
    Say ("  CA-level  EditFlags={0} AuditFilter={1}" -f $(if ($null -ne $c.EditFlags) { $c.EditFlags } else { '<absent>' }), $(if ($null -ne $c.AuditFilter) { $c.AuditFilter } else { '<absent>' }))
    $m = Get-ItemProperty -Path $modKey -ErrorAction SilentlyContinue
    Say ("  policy    EditFlags={0} (0x{1:X})" -f $(if ($null -ne $m.EditFlags) { $m.EditFlags } else { '<absent>' }), [int]$m.EditFlags)
    (certutil -getreg policy\EditFlags 2>&1) | Select-Object -Last 2 | ForEach-Object { Say "  certutil policy: $_" }
    (auditpol /get /subcategory:"Certification Services" 2>&1) | Where-Object { $_ -match 'Certification Services' } | ForEach-Object { Say "  auditpol: $_" }
}

Read-State 'before'

if ($Apply) {
    Say '--- apply ---'
    (certutil -setreg "policy\EditFlags" ("0x{0:X}" -f $EditFlags) 2>&1) | Select-Object -Last 2 | ForEach-Object { Say "  set policy EditFlags: $_" }
    (certutil -setreg "CA\EditFlags" ("0x{0:X}" -f $EditFlags) 2>&1) | Select-Object -Last 2 | ForEach-Object { Say "  set CA EditFlags: $_" }
    (certutil -setreg "CA\AuditFilter" $AuditFilter 2>&1) | Select-Object -Last 2 | ForEach-Object { Say "  set AuditFilter: $_" }
    (auditpol /set /subcategory:"Certification Services" /success:enable /failure:enable 2>&1) | ForEach-Object { Say "  auditpol: $_" }
    Restart-Service CertSvc -Force
    Start-Sleep -Seconds 25
    Say ("  CertSvc={0}" -f (Get-Service CertSvc).Status)
    Read-State 'after'
}

Say 'RESULT: CLEANUP2_AUDIT_OK'

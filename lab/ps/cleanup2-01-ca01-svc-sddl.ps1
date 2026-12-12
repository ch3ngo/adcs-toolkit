<#
cleanup2-01-ca01-svc-sddl.ps1
Cleanup 2, step 2a: capture the clean service DACL and CA policy values from a
known-good reference (base-unpatched CA01) so the esc-full contamination can be
reverted to the real default instead of a guessed SDDL.

Run on CA01 as local Administrator.
#>
$ErrorActionPreference = 'Continue'
$outDir = 'C:\lab\export'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$out = "$outDir\cleanup2-base-ca01.txt"
"cleanup2 base reference, $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss'), host=$env:COMPUTERNAME" | Set-Content -Path $out -Encoding UTF8
function Say($s) { $s | Tee-Object -FilePath $out -Append | Out-Host }

Say '--- sc qc CertSvc ---'
(sc.exe qc CertSvc 2>&1) | ForEach-Object { Say "  $_" }
Say '--- sc sdshow CertSvc ---'
(sc.exe sdshow CertSvc 2>&1) | ForEach-Object { Say "  $_" }

$caKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\LAB-CA01-CA'
$modKey = "$caKey\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy"
Say '--- CA-level values (EditFlags/AuditFilter) ---'
try {
    $c = Get-ItemProperty -Path $caKey -ErrorAction Stop
    Say ("  EditFlags   = {0}" -f $(if ($null -ne $c.EditFlags) { $c.EditFlags } else { '<absent>' }))
    Say ("  AuditFilter = {0}" -f $(if ($null -ne $c.AuditFilter) { $c.AuditFilter } else { '<absent>' }))
} catch { Say "  CA key read failed: $_" }
Say '--- policy module values ---'
try {
    $m = Get-ItemProperty -Path $modKey -ErrorAction Stop
    Say ("  EditFlags   = {0} (0x{1:X})" -f $m.EditFlags, [int]$m.EditFlags)
    Say ("  AuditFilter = {0}" -f $(if ($null -ne $m.AuditFilter) { $m.AuditFilter } else { '<absent>' }))
    Say ("  DisableExtensionList = [{0}]" -f (@($m.DisableExtensionList) -join ','))
} catch { Say "  policy key read failed: $_" }
Say '--- certutil views ---'
foreach ($p in @('CA\EditFlags', 'CA\AuditFilter', 'policy\EditFlags')) {
    Say "  certutil -getreg $p"
    (certutil -getreg $p 2>&1) | ForEach-Object { Say "    $_" }
}
Say '--- CertSvc service state ---'
(Get-Service CertSvc | Select-Object Name, Status, StartType | Format-List | Out-String) -split "`r?`n" | Where-Object { $_.Trim() } | ForEach-Object { Say "  $_" }
Say 'RESULT: CLEANUP2_BASE_REFERENCE_OK'

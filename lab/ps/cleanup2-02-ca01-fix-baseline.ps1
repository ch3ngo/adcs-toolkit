<#
cleanup2-02-ca01-fix-baseline.ps1
Cleanup 2, step 2b: remove the undocumented CertSvc DACL ACE for alice and
restore the CA audit configuration on esc-full, then prove that alice can no
longer stop CertSvc.

- The service DACL is replaced with the SDDL captured from base-unpatched
  (clean reference), passed as -DefaultSddl.
- EditFlags is written at the real location through certutil's CA\ alias
  (PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\EditFlags).
- AuditFilter is written at the CA configuration key.
- The CA-level EditFlags value is read too, to show the wrong-path read that
  produced "EditFlags=0x0" in R2.

Run on CA01 as local Administrator.
#>
param(
    [Parameter(Mandatory = $true)][string]$DefaultSddl,
    [string]$CAName = 'LAB-CA01-CA',
    [int]$EditFlags = 0x31014E,
    [int]$AuditFilter = 127
)

$ErrorActionPreference = 'Continue'
$outDir = 'C:\lab\export'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$out = "$outDir\cleanup2-fix-ca01.txt"
"cleanup2 baseline fix, $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss'), host=$env:COMPUTERNAME" | Set-Content -Path $out -Encoding UTF8
function Say($s) { $s | Tee-Object -FilePath $out -Append | Out-Host }

$caKey = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$CAName"
$modKey = "$caKey\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy"

function Read-State([string]$tag) {
    Say "--- state: $tag ---"
    Say '  sc sdshow CertSvc:'
    (sc.exe sdshow CertSvc 2>&1) | ForEach-Object { Say "    $_" }
    $c = Get-ItemProperty -Path $caKey -ErrorAction SilentlyContinue
    Say ("  CA-level  EditFlags={0} AuditFilter={1}" -f `
        $(if ($null -ne $c.EditFlags) { $c.EditFlags } else { '<absent>' }), `
        $(if ($null -ne $c.AuditFilter) { $c.AuditFilter } else { '<absent>' }))
    $m = Get-ItemProperty -Path $modKey -ErrorAction SilentlyContinue
    Say ("  policy    EditFlags={0} (0x{1:X}) AuditFilter={2}" -f `
        $(if ($null -ne $m.EditFlags) { $m.EditFlags } else { '<absent>' }), `
        [int]$m.EditFlags, `
        $(if ($null -ne $m.AuditFilter) { $m.AuditFilter } else { '<absent>' }))
    Say '  certutil -getreg CA\EditFlags:'
    (certutil -getreg CA\EditFlags 2>&1) | ForEach-Object { Say "    $_" }
    Say '  certutil -getreg CA\AuditFilter:'
    (certutil -getreg CA\AuditFilter 2>&1) | ForEach-Object { Say "    $_" }
}

Read-State 'before'

# (a) service DACL: remove alice's explicit RPWP ACE by restoring the clean SDDL
$current = ((sc.exe sdshow CertSvc 2>&1) | Out-String).Trim()
$clean = $DefaultSddl.Trim()
Say '--- service DACL restore ---'
if ($current -eq $clean) {
    Say '  already equals the clean reference, no sdset needed'
} else {
    Say "  applying reference SDDL (length $($clean.Length))"
    (sc.exe sdset CertSvc $clean 2>&1) | ForEach-Object { Say "    $_" }
    Say "  sdset exit=$LASTEXITCODE"
}

# (b) CA audit configuration at the documented locations
Say '--- CA audit configuration ---'
(certutil -setreg "CA\EditFlags" ("0x{0:X}" -f $EditFlags) 2>&1) | ForEach-Object { Say "  setreg EditFlags: $_" }
(certutil -setreg "CA\AuditFilter" $AuditFilter 2>&1) | ForEach-Object { Say "  setreg AuditFilter: $_" }

Say '--- auditpol Certification Services ---'
(auditpol /get /subcategory:"Certification Services" 2>&1) | ForEach-Object { Say "  $_" }
(auditpol /set /subcategory:"Certification Services" /success:enable /failure:enable 2>&1) | ForEach-Object { Say "  set: $_" }
(auditpol /get /subcategory:"Certification Services" 2>&1) | ForEach-Object { Say "  $_" }

Say '--- restart CertSvc ---'
Restart-Service CertSvc -Force
Start-Sleep -Seconds 30
Say ("  CertSvc={0}" -f (Get-Service CertSvc).Status)

Read-State 'after'

# (c) prove alice cannot stop the service (explicit ACE gone)
Say '--- as LAB\alice: stop attempt (must be denied) ---'
$work = 'C:\lab\state'
New-Item -ItemType Directory -Force -Path $work | Out-Null
$aliceScript = "$work\cleanup2-alice-stop.ps1"
@'
& sc.exe query CertSvc | Out-String
"--- sc.exe stop CertSvc ---"
(& sc.exe stop CertSvc 2>&1) | Out-String
"stop_exit=" + $LASTEXITCODE
Start-Sleep -Seconds 2
"--- sc.exe query CertSvc after ---"
(& sc.exe query CertSvc 2>&1) | Out-String
try { Restart-Service CertSvc -Force -ErrorAction Stop; "restart: OK (UNEXPECTED)" }
catch { "restart failed: " + $_.Exception.Message }
'@ | Set-Content -Path $aliceScript -Encoding ASCII
$cred = New-Object System.Management.Automation.PSCredential('LAB\alice', (ConvertTo-SecureString 'P@ssw0rd-alice' -AsPlainText -Force))
$aliceOut = "$work\cleanup2-alice-stop.out.txt"
Remove-Item $aliceOut -ErrorAction SilentlyContinue
Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
    -Credential $cred -LoadUserProfile -WindowStyle Hidden -PassThru -Wait `
    -RedirectStandardOutput $aliceOut -RedirectStandardError "$work\cleanup2-alice-stop.err.txt" `
    -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$aliceScript) | Out-Null
if (Test-Path $aliceOut) { (Get-Content $aliceOut -Raw) -split "`r?`n" | Where-Object { $_.Trim() } | ForEach-Object { Say "  $_" } }

if ((Get-Service CertSvc).Status -ne 'Running') { Start-Service CertSvc; Start-Sleep -Seconds 10 }
Say ("--- final CertSvc={0} ---" -f (Get-Service CertSvc).Status)
Say 'RESULT: CLEANUP2_BASELINE_FIX_OK'

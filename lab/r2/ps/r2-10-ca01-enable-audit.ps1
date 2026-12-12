$ErrorActionPreference='Continue'
"== before =="
$c = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\LAB-CA01-CA'
"EditFlags=0x{0:X} AuditFilter={1}" -f [int]$c.EditFlags, $c.AuditFilter
"== set 0x31014E =="
certutil -setreg CA\EditFlags 0x31014E 2>&1 | Out-String
"== restart CertSvc =="
Restart-Service CertSvc -Force
Start-Sleep -Seconds 25
$c2 = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\LAB-CA01-CA'
"after EditFlags=0x{0:X} AuditFilter={1} svc={2}" -f [int]$c2.EditFlags, $c2.AuditFilter, (Get-Service CertSvc).Status
certutil -ping 2>&1 | Select-String alive

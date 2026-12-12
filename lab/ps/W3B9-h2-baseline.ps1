# W3B9-h2-baseline.ps1 - H2 baseline: DB row count, EditFlags, and the last
# rows before the 0x1000 request (block 9)
$ErrorActionPreference = 'Continue'
"=== EditFlags ==="
certutil -getreg policy\EditFlags 2>&1 | Select-String -Pattern 'EditFlags'
"=== request rows (RequestID>0, first 8 columns) ==="
certutil -view -restrict "RequestID>=0" -out "RequestID,Disposition,SerialNumber,CommonName" 2>&1 |
  Select-String -Pattern 'Issued Request ID|Request Disposition|Serial Number|Issued Common Name|Rows' | Select-Object -Last 30
"=== H2-NoPersist template flags (LDAP) ==="
$cfg = (Get-ADRootDSE).configurationNamingContext
$t = Get-ADObject -SearchBase "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg" -Filter "name -eq 'H2-NoPersist'" -Properties flags,'pKIKeyUsage','msPKI-Certificate-Name-Flag','msPKI-Template-Schema-Version'
"flags=0x{0:X} schema={1} nameflag=0x{2:X}" -f [int]$t.flags, $t.'msPKI-Template-Schema-Version', [int]$t.'msPKI-Certificate-Name-Flag'
"=== audit state ==="
$ef = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\LAB-CA01-CA\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy').EditFlags
"EditFlags decimal = $ef (0x{0:X})" -f $ef
"AuditFilter = " + (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\LAB-CA01-CA').AuditFilter

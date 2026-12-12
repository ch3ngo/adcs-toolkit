param([string]$Mac)
$ErrorActionPreference = 'Continue'
'=== post-restore health check, DC01 ==='
"domain       : $((Get-ADDomain).DNSRoot)"
"ntds         : $((Get-Service NTDS).Status)"
"dns          : $((Get-Service DNS).Status)"
$cfg = (Get-ADRootDSE).configurationNamingContext
$na = Get-ADObject -Identity "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,$cfg" -Properties cACertificate,nTSecurityDescriptor
"NTAuth cACertificate values : $(@($na.cACertificate).Count)"
$bob = @($na.nTSecurityDescriptor.Access | Where-Object { $_.IdentityReference -match 'bob' })
"bob ACEs on NTAuth          : $($bob.Count)"
$tpl = Get-ADObject -Identity "CN=ESC4-Writable,CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg" -Properties msPKI-Certificate-Name-Flag
"ESC4-Writable name flag     : $($tpl.'msPKI-Certificate-Name-Flag')"
$esc = Get-ADObject -Identity "CN=LAB-CA01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg" -Properties certificateTemplates
"SubCA still published       : $($esc.certificateTemplates -contains 'SubCA')"
'RESULT: DC_HEALTH_DONE'

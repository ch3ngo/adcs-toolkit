param([string]$Mac)
$ErrorActionPreference = 'Continue'
'=== post-restore health check, CA01 ==='
"certsrv      : $((Get-Service CertSvc).Status)"
"w3svc        : $((Get-Service W3SVC).Status)"
(certutil -ping 2>&1 | Select-String 'alive') -join ''
$t = (certutil -CATemplates 2>&1 | Select-String '^SubCA')
"SubCA in CA list : $([bool]$t)"
'RESULT: CA_HEALTH_DONE'

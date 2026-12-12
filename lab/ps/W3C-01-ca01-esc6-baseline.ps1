param([string]$Tag = 'baseline')
$ErrorActionPreference = 'Continue'
$ca = 'LAB-CA01-CA'
$policyKey = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$ca\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy"
$caKey = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$ca"

"=== ESC6 baseline, CA01, tag=$Tag ==="
"time                 : $((Get-Date).ToString('s'))"
$ef = (Get-ItemProperty -Path $policyKey -Name EditFlags).EditFlags
("EditFlags            : {0} (0x{1:X})" -f $ef, $ef)
"EDITF_ATTRIBUTESUBJECTALTNAME2 (0x40000): $([bool]($ef -band 0x40000))"
$del = (Get-ItemProperty -Path $policyKey -Name DisableExtensionList -ErrorAction SilentlyContinue).DisableExtensionList
"DisableExtensionList : [$((@($del) | Where-Object { $_ }) -join ', ')]"
$if = (Get-ItemProperty -Path $caKey -Name InterfaceFlags -ErrorAction SilentlyContinue).InterfaceFlags
"InterfaceFlags       : $if"
$audit = (Get-ItemProperty -Path $caKey -Name AuditFilter -ErrorAction SilentlyContinue).AuditFilter
"AuditFilter          : $audit"
"certsrv              : $((Get-Service CertSvc).Status)"
"--- CA security descriptor (CA\Security) ---"
(certutil -getreg "CA\Security" 2>&1 | Out-String)
"--- published templates ---"
(certutil -CATemplates 2>&1 | Select-String -Pattern 'Access is denied|^[A-Za-z].*: ' | Out-String)
'RESULT: ESC6_CA_BASELINE_DONE'

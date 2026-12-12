<#
W3F-02-dc01-esc15-nameflag.ps1
Wave 3 block 6, ESC15 Q27. Reads/sets msPKI-Certificate-Name-Flag on
ESC15-V1ESS so the same v1 template can be tested with and without
CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT (0x1).

  -Action show | noess | ess
#>
param([ValidateSet('show','noess','ess')][string]$Action = 'show')
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$config = (Get-ADRootDSE).ConfigurationNamingContext
$dn = "CN=ESC15-V1ESS,CN=Certificate Templates,CN=Public Key Services,CN=Services,$config"

$tpl = Get-ADObject $dn -Properties msPKI-Certificate-Name-Flag,msPKI-Enrollment-Flag,msPKI-Template-Schema-Version,pKIExtendedKeyUsage,msPKI-Certificate-Policy
Write-Host ("before: nameFlag={0} enrollFlag={1} schema={2} EKU={3} policy={4}" -f `
    $tpl.'msPKI-Certificate-Name-Flag', $tpl.'msPKI-Enrollment-Flag', $tpl.'msPKI-Template-Schema-Version', `
    ($tpl.pKIExtendedKeyUsage -join ','), ($tpl.'msPKI-Certificate-Policy' -join ','))

switch ($Action) {
    'noess' { Set-ADObject $dn -Replace @{'msPKI-Certificate-Name-Flag' = 0}; Write-Host 'set nameFlag=0 (no EnrolleeSuppliesSubject)' }
    'ess'   { Set-ADObject $dn -Replace @{'msPKI-Certificate-Name-Flag' = 1}; Write-Host 'set nameFlag=1 (EnrolleeSuppliesSubject)' }
}

$tpl = Get-ADObject $dn -Properties msPKI-Certificate-Name-Flag,msPKI-Enrollment-Flag,msPKI-Template-Schema-Version
Write-Host ("after : nameFlag={0} enrollFlag={1} schema={2}" -f `
    $tpl.'msPKI-Certificate-Name-Flag', $tpl.'msPKI-Enrollment-Flag', $tpl.'msPKI-Template-Schema-Version')
Write-Host 'RESULT: W3F02_OK'

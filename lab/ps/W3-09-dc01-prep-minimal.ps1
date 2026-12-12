<#
W3-09-dc01-prep-minimal.ps1
Wave 3, Q5: prepare the hand-built template for the certutil publish test.

 1. set msPKI-Certificate-Name-Flag = 0x82000000 on W3-Minimal (the hand-built
    template was created with 0x0, which makes the CA answer 0x80094001)
 2. unpublish W3-Minimal from CN=LAB-CA01-CA so it can be re-published with
    certutil -SetCATemplates +W3-Minimal on the CA
 3. print the resulting state

Run on DC01 as Administrator.
#>

param([string]$Mac)

$ErrorActionPreference = 'Stop'
$cfg = (Get-ADRootDSE).configurationNamingContext
$tplBase = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$svcDn = "CN=LAB-CA01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg"
$out = New-Object System.Collections.Generic.List[string]
function L { param([string]$s) $out.Add($s); Write-Host $s }

L "=== W3-09 prep W3-Minimal on $env:COMPUTERNAME at $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') ==="

$dn = "CN=W3-Minimal,$tplBase"
$o = Get-ADObject -Identity $dn -Properties 'msPKI-Certificate-Name-Flag', revision, flags,
    'msPKI-Template-Schema-Version', pKIExtendedKeyUsage,
    'msPKI-Certificate-Application-Policy', 'msPKI-Cert-Template-OID'
L ("before: nameFlag=0x{0:X} revision={1} flags=0x{2:X} schema={3}" -f `
    [int64]$o.'msPKI-Certificate-Name-Flag', $o.revision, [int64]$o.flags, $o.'msPKI-Template-Schema-Version')
L ("before: eku={0} appPolicy={1} oid={2}" -f ($o.pKIExtendedKeyUsage -join ','),
    ($o.'msPKI-Certificate-Application-Policy' -join ','), $o.'msPKI-Cert-Template-OID')

$t = [ADSI]"LDAP://$dn"
$t.Properties['msPKI-Certificate-Name-Flag'].Value = 0x82000000
$t.Properties['revision'].Value = [int]$o.revision + 1
$t.SetInfo()

$svc = Get-ADObject -Identity $svcDn -Properties certificateTemplates
$had = @($svc.certificateTemplates) -contains 'W3-Minimal'
L ("published before: {0}" -f $had)
$keep = @($svc.certificateTemplates | Where-Object { $_ -ne 'W3-Minimal' })
Set-ADObject -Identity $svcDn -Replace @{ certificateTemplates = [string[]]$keep }
$svc2 = Get-ADObject -Identity $svcDn -Properties certificateTemplates
L ("published after unpublish: {0}" -f (@($svc2.certificateTemplates) -contains 'W3-Minimal'))

$o2 = Get-ADObject -Identity $dn -Properties 'msPKI-Certificate-Name-Flag', revision
L ("after:  nameFlag=0x{0:X} revision={1}" -f [int64]$o2.'msPKI-Certificate-Name-Flag', $o2.revision)

$out | Set-Content -Path 'C:\lab\export\W3-09-prep-minimal.txt' -Encoding UTF8
L 'RESULT: PREP_MINIMAL_DONE'

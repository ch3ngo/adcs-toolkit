<#
W3F-03-dc01-kdc-template.ps1
Wave 3 block 6 support fix: the rebuilt DC01 certificate from wave 2A carries
Client + Server Authentication only and the KDC on 20348.587 refuses PKINIT
with KDC_ERR_PADATA_TYPE_NOSUPP. Create a minimal W3F-KDC template (schema 2,
EnrolleeSuppliesSubject, Kerberos Authentication EKU) so the DC can hold a
usable PKINIT certificate again. Lab-support object, deleted after the block.

  -Action create | delete | show
#>
param([ValidateSet('create','delete','show')][string]$Action = 'show')
$ErrorActionPreference = 'Stop'
$cfg = (Get-ADRootDSE).configurationNamingContext
$tplBase = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$oidBase = "CN=OID,CN=Public Key Services,CN=Services,$cfg"
$name = 'W3F-KDC'
$oid = '1.3.6.1.4.1.311.21.8.1934178.7574290.2703770.4099705.8100017.194.1.121'
$KDC_EKU = '1.3.6.1.5.2.3.5'
$RIGHT_ENROLL = [guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55'

$skipOnCopy = @(
    'distinguishedName','cn','name','objectClass','objectGUID','objectSid',
    'whenCreated','whenChanged','uSNCreated','uSNChanged','dSCorePropagationData',
    'instanceType','nTSecurityDescriptor','canonicalName','msPKI-Cert-Template-OID',
    'revision','displayName','objectCategory','subSchemaSubEntry','currentValue',
    'msDS-ObjectReference','msPKI-Template-Schema-Version'
)

function Show-Template {
    $t = Get-ADObject "CN=$name,$tplBase" -Properties * -ErrorAction SilentlyContinue
    if (-not $t) { Write-Host "template ${name}: MISSING"; return }
    Write-Host ("template {0}: schema={1} nameFlag={2} enrollFlag={3} flags={4} EKU={5} appPolicy={6} oid={7}" -f `
        $name, $t.'msPKI-Template-Schema-Version', $t.'msPKI-Certificate-Name-Flag', $t.'msPKI-Enrollment-Flag', `
        $t.flags, ($t.pKIExtendedKeyUsage -join ','), ($t.'msPKI-Certificate-Application-Policy' -join ','), $t.'msPKI-Cert-Template-OID')
}

if ($Action -eq 'show') { Show-Template; Write-Host 'RESULT: W3F03_SHOW_OK'; return }

if ($Action -eq 'delete') {
    try { Remove-ADObject "CN=$name,$tplBase" -Confirm:$false; Write-Host "deleted template" } catch { Write-Host "template delete: $($_.Exception.Message)" }
    $o = Get-ADObject -SearchBase $oidBase -Filter "msPKI-Cert-Template-OID -eq '$oid'" -ErrorAction SilentlyContinue
    if ($o) { Remove-ADObject $o.DistinguishedName -Confirm:$false; Write-Host "deleted OID object" }
    Write-Host 'RESULT: W3F03_DELETE_OK'
    return
}

$dn = "CN=$name,$tplBase"
if (-not (Get-ADObject -Filter "distinguishedName -eq '$dn'" -ErrorAction SilentlyContinue)) {
    $src = [ADSI]"LDAP://CN=User,$tplBase"
    $parent = [ADSI]"LDAP://$tplBase"
    $new = $parent.Create('pKICertificateTemplate', "CN=$name")
    foreach ($p in $src.Properties.PropertyNames) {
        if ($skipOnCopy -contains $p) { continue }
        try { $vals = $src.Properties[$p].Value; if ($null -ne $vals) { $new.Properties[$p].Value = $vals } } catch { }
    }
    $new.SetInfo()
    Write-Host "created CN=$name from User"
} else { Write-Host "template exists, re-applying overrides" }

$t = [ADSI]"LDAP://$dn"
$t.Properties['displayName'].Value = 'W3F KDC'
$t.Properties['msPKI-Cert-Template-OID'].Value = $oid
$t.Properties['msPKI-Template-Schema-Version'].Value = 2
$t.Properties['msPKI-Template-Minor-Revision'].Value = 100
$t.Properties['msPKI-Certificate-Name-Flag'].Value = 1
$t.Properties['msPKI-Enrollment-Flag'].Value = 0
$t.Properties['msPKI-RA-Signature'].Value = 0
$t.Properties['flags'].Value = 66106
$t.Properties['pKIExtendedKeyUsage'].Value = @($KDC_EKU)
$t.Properties['msPKI-Certificate-Application-Policy'].Value = @($KDC_EKU)
$t.SetInfo()

# Enroll for Administrator (the requester) and Read for Everyone.
$sid = (New-Object System.Security.Principal.NTAccount('LAB\Administrator')).Translate([System.Security.Principal.SecurityIdentifier])
$acl = $t.ObjectSecurity
$ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid,
    [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
    [System.Security.AccessControl.AccessControlType]::Allow, $RIGHT_ENROLL)
$acl.AddAccessRule($ace)
$t.ObjectSecurity = $acl
$t.CommitChanges()
Write-Host "EKU and Enroll ACE set"

# OID registration object.
$existing = Get-ADObject -SearchBase $oidBase -Filter "msPKI-Cert-Template-OID -eq '$oid'" -ErrorAction SilentlyContinue
if (-not $existing) {
    $last = $oid.Split('.')[-1]
    $suffix = [guid]::NewGuid().ToString('N').ToUpper()
    $container = [ADSI]"LDAP://$oidBase"
    $obj = $container.Create('msPKI-Enterprise-Oid', "CN=$last.$suffix")
    $obj.Properties['displayName'].Value = 'W3F KDC'
    $obj.Properties['msPKI-Cert-Template-OID'].Value = $oid
    $obj.Properties['flags'].Value = 1
    $obj.SetInfo()
    Write-Host "OID object created"
}
Show-Template
Write-Host 'RESULT: W3F03_CREATE_OK'

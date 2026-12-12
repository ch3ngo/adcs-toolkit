# h1-02-create-generic.ps1 - create a template that was never an ESC:
# a fresh copy of the stock User template named H1-Generic, published, with
# ONLY an ESC4 WriteProperty ACE for LAB\alice added (the copy keeps User's
# ACL, so Authenticated Users can still enroll).
#   -Name H1-Generic [-Publish]
param([string]$Name = 'H1-Generic', [switch]$Publish)
$ErrorActionPreference = 'Stop'
$cfg = (Get-ADRootDSE).configurationNamingContext
$schemaNc = (Get-ADRootDSE).schemaNamingContext
$base = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$srcDn = (Get-ADObject -SearchBase $base -Filter "name -eq 'User'").DistinguishedName
$dn = "CN=$Name,$base"

$existing = Get-ADObject -SearchBase $base -Filter "name -eq '$Name'" -Properties name -ErrorAction SilentlyContinue
if ($existing) { Remove-ADObject -Identity $existing.DistinguishedName -Confirm:$false; "=== removed the old $Name" }

$src = Get-ADObject -Identity $srcDn -Properties *
$parent = [adsi]"LDAP://$base"
$new = $parent.Create('pKICertificateTemplate', "CN=$Name")
$new.Put('displayName', $Name)
$new.SetInfo()
"=== created bare $Name"

$attrNames = 'flags','revision','pKIDefaultKeySpec','pKIKeyUsage','pKIMaxIssuingDepth',
    'pKICriticalExtensions','pKIExtendedKeyUsage','pKIExpirationPeriod','pKIOverlapPeriod','pKIDefaultCSPs',
    'msPKI-Certificate-Name-Flag','msPKI-Certificate-Application-Policy','msPKI-Certificate-Policy',
    'msPKI-Enrollment-Flag','msPKI-Private-Key-Flag','msPKI-RA-Signature','msPKI-RA-Application-Policies',
    'msPKI-RA-Policies','msPKI-Supersede-Templates','msPKI-Minimal-Key-Size',
    'msPKI-Template-Schema-Version','msPKI-Template-Minor-Revision'
$copied = 0
foreach ($ln in $attrNames) {
    $v = $src.$ln
    if ($null -eq $v) { continue }
    if ($v -is [Microsoft.ActiveDirectory.Management.ADPropertyValueCollection]) { $v = @($v) }
    if ($v -is [array] -and $v.Count -eq 0) { continue }
    $o = [adsi]"LDAP://$dn"
    try { $o.Put($ln, $v); $o.SetInfo(); $copied++ } catch { "skip $ln : $($_.Exception.Message)" }
}
"=== copied $copied attributes from User"

# copy User's security descriptor so the copy keeps the same enrollment rights
$sddl = (Get-Acl "AD:$srcDn").Sddl
$aclNew = Get-Acl "AD:$dn"
$aclNew.SetSecurityDescriptorSddlForm($sddl)
Set-Acl -Path "AD:$dn" -AclObject $aclNew
"=== copied the ACL (SDDL) from User"

# ESC4 write grant for alice: exactly the attributes H1 needs, nothing else.
$acl = Get-Acl "AD:$dn"
$alice = New-Object System.Security.Principal.NTAccount('LAB','alice')
$sid = $alice.Translate([System.Security.Principal.SecurityIdentifier])
function AttrGuid($attr) {
    $o = Get-ADObject -SearchBase $schemaNc -LDAPFilter "(ldapDisplayName=$attr)" -Properties schemaIDGUID
    [guid]$o.schemaIDGUID
}
foreach ($a in 'flags','pKIKeyUsage','pKIMaxIssuingDepth','pKIExtendedKeyUsage','msPKI-Certificate-Application-Policy') {
    $g = [guid](AttrGuid $a)
    $rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
        $sid, [System.DirectoryServices.ActiveDirectoryRights]'WriteProperty',
        [System.Security.AccessControl.AccessControlType]'Allow', $g)
    $acl.AddAccessRule($rule)
    "ACE: alice WriteProperty $a ($g)"
}
Set-Acl -Path "AD:$dn" -AclObject $acl

"=== template values ==="
$t = Get-ADObject -Identity $dn -Properties flags,'pKIKeyUsage','pKIMaxIssuingDepth',revision,'pKIExtendedKeyUsage','msPKI-Certificate-Application-Policy','msPKI-Certificate-Name-Flag','msPKI-Template-Schema-Version'
"flags=0x{0:X} ku={1} depth={2} revision={3} eku={4} apppolicy={5} nameflag=0x{6:X} schema={7}" -f [int]$t.flags,
  (($t.pKIKeyUsage | ForEach-Object { '{0:X2}' -f $_ }) -join ' '), $t.pKIMaxIssuingDepth, $t.revision,
  ($t.pKIExtendedKeyUsage -join ','), ($t.'msPKI-Certificate-Application-Policy' -join ','),
  [int]$t.'msPKI-Certificate-Name-Flag', $t.'msPKI-Template-Schema-Version'
if ($Publish) {
    "=== publish on LAB-CA01-CA ==="
    & certutil -SetCATemplates "+$Name" 2>&1 | Select-Object -Last 3
    & certutil -CATemplates 2>&1 | Select-String -Pattern $Name
}
'~DONE'

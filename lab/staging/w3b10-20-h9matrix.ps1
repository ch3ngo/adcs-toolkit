<#
w3b10-20-h9matrix.ps1
Build the 8-cell H9 matrix with CT_FLAG_ALLOW_ENROLL_ON_BEHALF_OF (0x800)
in msPKI-Enrollment-Flag (NOT in template flags, which was the block-3 error):
  schema 1/2 x msPKI-RA-Signature 0/1 x 0x800 on/off
Each template is a copy of H6-RenewalFlags (schema 2, client auth, nameFlag 0x1)
with alice Enroll. Prints the resulting values.
#>
$ErrorActionPreference = 'Stop'
$cfg = (Get-ADRootDSE).configurationNamingContext
$tplBase = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$oidBase = "CN=OID,CN=Public Key Services,CN=Services,$cfg"
$oidPrefix = '1.3.6.1.4.1.311.21.8.1934178.7574290.2703770.4099705.8100017.194.1.'
$RIGHT_ENROLL = [GUID]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
$skipOnCopy = @(
    'distinguishedName','cn','name','objectClass','objectGUID','objectSid',
    'whenCreated','whenChanged','uSNCreated','uSNChanged','dSCorePropagationData',
    'instanceType','nTSecurityDescriptor','canonicalName','msPKI-Cert-Template-OID',
    'revision','displayName','objectCategory','subSchemaSubEntry','currentValue',
    'msDS-ObjectReference'
)
function Get-NextOid {
    $used = @{}
    Get-ADObject -SearchBase $tplBase -Filter 'objectClass -eq "pKICertificateTemplate"' -Properties 'msPKI-Cert-Template-OID' |
        ForEach-Object {
            $o = $_.'msPKI-Cert-Template-OID'
            if ($o -and $o.StartsWith($oidPrefix)) { $n=0; if ([int]::TryParse($o.Substring($oidPrefix.Length),[ref]$n)) { $used[$n]=$true } }
        }
    $n = 130
    while ($used.ContainsKey($n)) { $n++ }
    return "$oidPrefix$n"
}
$cells = @(
    @{n='W3B10-800-v1-ra0';  schema=1; flag=0x800; ra=0},
    @{n='W3B10-800-v1-ra1';  schema=1; flag=0x800; ra=1},
    @{n='W3B10-800-v2-ra0';  schema=2; flag=0x800; ra=0},
    @{n='W3B10-800-v2-ra1';  schema=2; flag=0x800; ra=1},
    @{n='W3B10-n800-v1-ra0'; schema=1; flag=0x0;   ra=0},
    @{n='W3B10-n800-v1-ra1'; schema=1; flag=0x0;   ra=1},
    @{n='W3B10-n800-v2-ra0'; schema=2; flag=0x0;   ra=0},
    @{n='W3B10-n800-v2-ra1'; schema=2; flag=0x0;   ra=1}
)
foreach ($c in $cells) {
    $name = $c.n
    $dn = "CN=$name,$tplBase"
    $probe = [ADSI]"LDAP://$dn"
    $exists = $false
    try { if ($probe.Properties['cn'].Value) { $exists = $true } } catch { }
    if (-not $exists) {
        $src = [ADSI]"LDAP://CN=H6-RenewalFlags,$tplBase"
        $parent = [ADSI]"LDAP://$tplBase"
        $new = $parent.Create('pKICertificateTemplate', "CN=$name")
        foreach ($p in $src.Properties.PropertyNames) {
            if ($skipOnCopy -contains $p -or $p -eq 'msPKI-Template-Schema-Version') { continue }
            try { $vals = $src.Properties[$p].Value; if ($null -ne $vals) { $new.Properties[$p].Value = $vals } } catch { }
        }
        $oid = Get-NextOid
        $new.Properties['displayName'].Value = $name
        $new.Properties['msPKI-Cert-Template-OID'].Value = $oid
        $new.Properties['msPKI-Template-Schema-Version'].Value = [int]$c.schema
        $new.Properties['revision'].Value = 100
        $new.SetInfo()
        $last = $oid.Split('.')[-1]; $suffix = [guid]::NewGuid().ToString('N').ToUpper()
        $o = ([ADSI]"LDAP://$oidBase").Create('msPKI-Enterprise-Oid', "CN=$last.$suffix")
        $o.Properties['displayName'].Value = $name
        $o.Properties['msPKI-Cert-Template-OID'].Value = $oid
        $o.Properties['flags'].Value = 1
        $o.SetInfo()
    }
    $t = [ADSI]"LDAP://$dn"
    $t.Properties['msPKI-Enrollment-Flag'].Value = [int]$c.flag
    $t.Properties['msPKI-RA-Signature'].Value = [int]$c.ra
    $t.Properties['msPKI-Template-Schema-Version'].Value = [int]$c.schema
    $t.SetInfo()
    $t2 = [ADSI]"LDAP://$dn"
    $sid = (New-Object System.Security.Principal.NTAccount('LAB\alice')).Translate([System.Security.Principal.SecurityIdentifier])
    $acl = $t2.ObjectSecurity
    $have = $false
    foreach ($ace in $acl.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier])) {
        if ($ace.IdentityReference.Value -eq $sid.Value -and $ace.ActiveDirectoryRights -match 'ExtendedRight') { $have = $true }
    }
    if (-not $have) {
        $acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid,[System.DirectoryServices.ActiveDirectoryRights]::GenericRead,[System.Security.AccessControl.AccessControlType]::Allow)))
        $acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid,[System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,[System.Security.AccessControl.AccessControlType]::Allow,$RIGHT_ENROLL)))
        $t2.ObjectSecurity = $acl; $t2.CommitChanges()
    }
    $v = Get-ADObject -Identity $dn -Properties flags,msPKI-Certificate-Name-Flag,msPKI-Enrollment-Flag,msPKI-RA-Signature,msPKI-Template-Schema-Version,msPKI-Cert-Template-OID
    Write-Output ("CELL {0} schema={1} flags=0x{2:X} nameFlag=0x{3:X} enrollFlag=0x{4:X} raSig={5} oid={6}" -f $name,$v.'msPKI-Template-Schema-Version',$v.flags,$v.'msPKI-Certificate-Name-Flag',$v.'msPKI-Enrollment-Flag',$v.'msPKI-RA-Signature',$v.'msPKI-Cert-Template-OID')
}
Write-Output 'RESULT: W3B10_H9MATRIX_OK'

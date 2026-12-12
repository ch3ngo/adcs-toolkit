<#
w3b10-12-newtemplate.ps1
Create (or re-apply) one template by ADSI attribute copy from an existing one,
with its own OID object, an Enroll ACE and explicit flags. Reuses the method
proven in ps/2A-01-dc-templates.ps1 (full attribute copy, OID object created
under CN=OID with the CN=<last arc>.<guid> naming the CA expects).

  -Name ESC-Transplant -Source H6-RenewalFlags -NameFlag 0x9 -EnrollFlag 0x40
  -EnrollPrincipal alice
#>
param(
    [Parameter(Mandatory=$true)][string]$Name,
    [Parameter(Mandatory=$true)][string]$Source,
    [string]$NameFlag,
    [string]$EnrollFlag,
    [string]$Flags,
    [string]$RASig,
    [string]$EnrollPrincipal = 'alice',
    [switch]$Show
)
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
function ToInt([string]$s) {
    if ($null -eq $s -or $s -eq '') { return $null }
    if ($s -match '^0x') { return [int64][Convert]::ToInt64($s.Substring(2),16) }
    return [int64]$s
}
function Get-NextOid {
    $used = @{}
    Get-ADObject -SearchBase $tplBase -Filter 'objectClass -eq "pKICertificateTemplate"' -Properties 'msPKI-Cert-Template-OID' |
        ForEach-Object {
            $o = $_.'msPKI-Cert-Template-OID'
            if ($o -and $o.StartsWith($oidPrefix)) {
                $n = 0
                if ([int]::TryParse($o.Substring($oidPrefix.Length), [ref]$n)) { $used[$n] = $true }
            }
        }
    $n = 120
    while ($used.ContainsKey($n)) { $n++ }
    return "$oidPrefix$n"
}
$dn = "CN=$Name,$tplBase"
$probe = [ADSI]"LDAP://$dn"
$exists = $false
try { if ($probe.Properties['cn'].Value) { $exists = $true } } catch { }
if (-not $exists) {
    $src = [ADSI]"LDAP://CN=$Source,$tplBase"
    $parent = [ADSI]"LDAP://$tplBase"
    $new = $parent.Create('pKICertificateTemplate', "CN=$Name")
    $oid = Get-NextOid
    foreach ($p in $src.Properties.PropertyNames) {
        if ($skipOnCopy -contains $p) { continue }
        if ($p -eq 'msPKI-Template-Schema-Version') { continue }
        try {
            $vals = $src.Properties[$p].Value
            if ($null -ne $vals) { $new.Properties[$p].Value = $vals }
        } catch { }
    }
    $new.Properties['displayName'].Value = $Name
    $new.Properties['msPKI-Cert-Template-OID'].Value = $oid
    $new.Properties['msPKI-Template-Schema-Version'].Value = 2
    $new.Properties['revision'].Value = 100
    $new.SetInfo()
    Write-Output ("CREATED {0} oid={1}" -f $dn,$oid)
    # OID container object
    $last = $oid.Split('.')[-1]
    $suffix = [guid]::NewGuid().ToString('N').ToUpper()
    $container = [ADSI]"LDAP://$oidBase"
    $o = $container.Create('msPKI-Enterprise-Oid', "CN=$last.$suffix")
    $o.Properties['displayName'].Value = $Name
    $o.Properties['msPKI-Cert-Template-OID'].Value = $oid
    $o.Properties['flags'].Value = 1
    $o.SetInfo()
    Write-Output ("OIDOBJECT CN={0}.{1}" -f $last,$suffix)
} else {
    Write-Output ("EXISTS {0}" -f $dn)
}
# overrides
$t = [ADSI]"LDAP://$dn"
$changed = $false
foreach ($pair in @(@('msPKI-Certificate-Name-Flag',$NameFlag),@('msPKI-Enrollment-Flag',$EnrollFlag),@('flags',$Flags),@('msPKI-RA-Signature',$RASig))) {
    if ($pair[1]) { $t.Properties[$pair[0]].Value = [int](ToInt $pair[1]); $changed = $true; Write-Output ("SET {0}={1}" -f $pair[0],(ToInt $pair[1])) }
}
if ($changed) { $t.SetInfo() }
# Enroll ACE (idempotent: skip if an Enroll ACE for the principal exists)
$t2 = [ADSI]"LDAP://$dn"
$sid = (New-Object System.Security.Principal.NTAccount("LAB\$EnrollPrincipal")).Translate([System.Security.Principal.SecurityIdentifier])
$acl = $t2.ObjectSecurity
$have = $false
foreach ($ace in $acl.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier])) {
    if ($ace.IdentityReference.Value -eq $sid.Value -and $ace.ActiveDirectoryRights -match 'ExtendedRight') { $have = $true }
}
if (-not $have) {
    $read = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid,[System.DirectoryServices.ActiveDirectoryRights]::GenericRead,[System.Security.AccessControl.AccessControlType]::Allow)
    $acl.AddAccessRule($read)
    $en = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid,[System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,[System.Security.AccessControl.AccessControlType]::Allow,$RIGHT_ENROLL)
    $acl.AddAccessRule($en)
    $t2.ObjectSecurity = $acl
    $t2.CommitChanges()
    Write-Output ("ACE added for LAB\{0}: Read + Enroll" -f $EnrollPrincipal)
} else { Write-Output ("ACE present for LAB\{0}" -f $EnrollPrincipal) }
$v = Get-ADObject -Identity $dn -Properties flags,msPKI-Certificate-Name-Flag,msPKI-Enrollment-Flag,msPKI-RA-Signature,msPKI-Cert-Template-OID,revision
Write-Output ("STATE {0} flags={1} nameFlag={2} enrollFlag={3} raSig={4} oid={5} rev={6}" -f $Name,$v.flags,$v.'msPKI-Certificate-Name-Flag',$v.'msPKI-Enrollment-Flag',$v.'msPKI-RA-Signature',$v.'msPKI-Cert-Template-OID',$v.revision)
Write-Output 'RESULT: W3B10_NEWTEMPLATE_OK'

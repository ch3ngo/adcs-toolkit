<#
w3b10-56-efs-template.ps1 (H12 acceptance 2)
Create ESC-EfsArchival on DC01: a copy of ESC-UserArchival (schema 2, key
archival bit 0x1 + exportable 0x10, alice Enroll) whose EKU is Basic EFS
only, so the archived key is a real EFS key. Prints the resulting values.
#>
$ErrorActionPreference = 'Stop'
$cfg = (Get-ADRootDSE).ConfigurationNamingContext
$tplBase = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$oidBase = "CN=OID,CN=Public Key Services,CN=Services,$cfg"
$oidPrefix = '1.3.6.1.4.1.311.21.8.1934178.7574290.2703770.4099705.8100017.194.1.'
$RIGHT_ENROLL = [GUID]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
$skipOnCopy = @('distinguishedName','cn','name','objectClass','objectGUID','objectSid',
    'whenCreated','whenChanged','uSNCreated','uSNChanged','dSCorePropagationData',
    'instanceType','nTSecurityDescriptor','canonicalName','msPKI-Cert-Template-OID',
    'revision','displayName','objectCategory','subSchemaSubEntry','currentValue',
    'msDS-ObjectReference','msPKI-Template-Schema-Version')
$name = 'ESC-EfsArchival'
$dn = "CN=$name,$tplBase"
$probe = [ADSI]"LDAP://$dn"
$exists = $false
try { if ($probe.Properties['cn'].Value) { $exists = $true } } catch { }
if (-not $exists) {
    $src = [ADSI]"LDAP://CN=ESC-UserArchival,$tplBase"
    $parent = [ADSI]"LDAP://$tplBase"
    $new = $parent.Create('pKICertificateTemplate', "CN=$name")
    foreach ($p in $src.Properties.PropertyNames) {
        if ($skipOnCopy -contains $p) { continue }
        try { $vals = $src.Properties[$p].Value; if ($null -ne $vals) { $new.Properties[$p].Value = $vals } } catch { }
    }
    $used = @{}
    Get-ADObject -SearchBase $tplBase -Filter 'objectClass -eq "pKICertificateTemplate"' -Properties 'msPKI-Cert-Template-OID' | ForEach-Object {
        $o = $_.'msPKI-Cert-Template-OID'
        if ($o -and $o.StartsWith($oidPrefix)) { $n=0; if ([int]::TryParse($o.Substring($oidPrefix.Length),[ref]$n)) { $used[$n]=$true } }
    }
    $n = 130
    while ($used.ContainsKey($n)) { $n++ }
    $oid = "$oidPrefix$n"
    $new.Properties['displayName'].Value = $name
    $new.Properties['msPKI-Cert-Template-OID'].Value = $oid
    $new.Properties['revision'].Value = 100
    $new.Properties['pKIExtendedKeyUsage'].Value = '1.3.6.1.4.1.311.10.3.12'
    try { $new.Properties['msPKI-Certificate-Application-Policy'].Value = '1.3.6.1.4.1.311.10.3.12' } catch {}
    $new.SetInfo()
    $last = $oid.Split('.')[-1]; $suffix = [guid]::NewGuid().ToString('N').ToUpper()
    $o = ([ADSI]"LDAP://$oidBase").Create('msPKI-Enterprise-Oid', "CN=$last.$suffix")
    $o.Properties['displayName'].Value = $name
    $o.Properties['msPKI-Cert-Template-OID'].Value = $oid
    $o.Properties['flags'].Value = 1
    $o.SetInfo()
    Write-Output ("CREATED oid=$oid")
} else { Write-Output 'EXISTS' }
$t = [ADSI]"LDAP://$dn"
$t.Properties['pKIExtendedKeyUsage'].Value = '1.3.6.1.4.1.311.10.3.12'
try { $t.Properties['msPKI-Certificate-Application-Policy'].Value = '1.3.6.1.4.1.311.10.3.12' } catch {}
$t.SetInfo()
$sid = (New-Object System.Security.Principal.NTAccount('LAB\alice')).Translate([System.Security.Principal.SecurityIdentifier])
$t2 = [ADSI]"LDAP://$dn"
$acl = $t2.ObjectSecurity
$have = $false
foreach ($ace in $acl.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier])) {
    if ($ace.IdentityReference.Value -eq $sid.Value -and $ace.ActiveDirectoryRights -match 'ExtendedRight') { $have = $true }
}
if (-not $have) {
    $acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid,[System.DirectoryServices.ActiveDirectoryRights]::GenericRead,[System.Security.AccessControl.AccessControlType]::Allow)))
    $acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid,[System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,[System.Security.AccessControl.AccessControlType]::Allow,$RIGHT_ENROLL)))
    $t2.ObjectSecurity = $acl; $t2.CommitChanges()
    Write-Output 'ACE added for alice'
}
$v = Get-ADObject -Identity $dn -Properties msPKI-Private-Key-Flag,pKIExtendedKeyUsage,msPKI-Certificate-Name-Flag,msPKI-Template-Schema-Version,flags
Write-Output ("STATE pkf={0} eku={1} nameFlag={2} schema={3} flags={4}" -f $v.'msPKI-Private-Key-Flag',($v.pKIExtendedKeyUsage -join ','),$v.'msPKI-Certificate-Name-Flag',$v.'msPKI-Template-Schema-Version',$v.flags)
Write-Output 'RESULT: W3B10_EFS_TEMPLATE_OK'

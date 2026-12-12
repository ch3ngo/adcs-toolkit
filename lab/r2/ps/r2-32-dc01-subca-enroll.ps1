<#
r2-32-dc01-subca-enroll.ps1
Item 12 setup: give LAB\alice Enroll on the standard SubCA template
(CN=SubCA, displayName "Subordinate Certification Authority") so the sub CA
certificate can be issued without a DC admin doing the request.
#>
$ErrorActionPreference='Stop'
$cfg=(Get-ADRootDSE).configurationNamingContext
$dn="CN=SubCA,CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$RIGHT_ENROLL=[GUID]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
$sid=(New-Object System.Security.Principal.NTAccount('LAB\alice')).Translate([System.Security.Principal.SecurityIdentifier])
$t=[ADSI]"LDAP://$dn"
$acl=$t.ObjectSecurity
$have=$false
foreach($ace in $acl.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier])){
  if($ace.IdentityReference.Value -eq $sid.Value -and $ace.ActiveDirectoryRights -match 'ExtendedRight'){ $have=$true }
}
if(-not $have){
  $acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid,[System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,[System.Security.AccessControl.AccessControlType]::Allow,$RIGHT_ENROLL)))
  $t.ObjectSecurity=$acl; $t.CommitChanges()
}
"alice_enroll_present=$have"
$v=[ADSI]"LDAP://$dn"
foreach($ace in $v.ObjectSecurity.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier])){
  if($ace.IdentityReference.Value -eq $sid.Value){ "ACE {0} {1}" -f $ace.ActiveDirectoryRights,$ace.ObjectType }
}
"RESULT: R2_SUBCA_ENROLL_OK"

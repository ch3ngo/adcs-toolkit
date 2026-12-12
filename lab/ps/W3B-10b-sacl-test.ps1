<#
W3B-10b-sacl-test.ps1 - find the constructor that works on this build and apply
the audit ACE to the Certificate Templates container only, as a probe.
#>
param([string]$Mac)
$ErrorActionPreference = 'Continue'
$cfg = (Get-ADRootDSE).configurationNamingContext
$dn = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$everyone = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')
$rights = [int]([System.DirectoryServices.ActiveDirectoryRights]::WriteProperty -bor
                [System.DirectoryServices.ActiveDirectoryRights]::WriteDac -bor
                [System.DirectoryServices.ActiveDirectoryRights]::WriteOwner)
$auditFlags = [System.Security.AccessControl.AuditFlags]::Success -bor [System.Security.AccessControl.AuditFlags]::Failure
$inh = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit
$prop = [System.Security.AccessControl.PropagationFlags]::None

'--- constructors of ObjectAuditRule ---'
[System.Security.AccessControl.ObjectAuditRule].GetConstructors() | ForEach-Object { $_.ToString() }
'--- constructors of ActiveDirectoryAuditRule ---'
[System.DirectoryServices.ActiveDirectoryAuditRule].GetConstructors() | ForEach-Object { $_.ToString() }

'--- try ObjectAuditRule(8 args) ---'
try {
    $rule = New-Object System.Security.AccessControl.ObjectAuditRule($everyone, $rights, $false, $inh, $prop, $auditFlags, [guid]::Empty, [guid]::Empty)
    "constructed: $rule"
    $entry = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dn")
    $acl = $entry.psbase.ObjectSecurity
    $acl.AddAuditRule($rule)
    $entry.psbase.CommitChanges()
    'committed'
    $check = (New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dn")).psbase.ObjectSecurity
    'SACL now: ' + (($check.GetAuditRules($true,$false,[System.Security.Principal.SecurityIdentifier]) | ForEach-Object { "$($_.IdentityReference)|$($_.AuditFlags)|$($_.ActiveDirectoryRights)|inh=$($_.InheritanceFlags)" }) -join ' ; ')
    'SDDL now: ' + $check.Sddl
} catch {
    "FAILED: $($_.Exception.Message)"
}
'RESULT: SACL_TEST_DONE'

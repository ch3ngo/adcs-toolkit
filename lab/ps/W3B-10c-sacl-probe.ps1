<#
W3B-10c-sacl-probe.ps1 - try the 3-argument ActiveDirectoryAuditRule against
one object and report exactly what happens.
#>
param([string]$Mac)
$ErrorActionPreference = 'Continue'
$cfg = (Get-ADRootDSE).configurationNamingContext
$dn = "CN=ESC4-Writable,CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"

'--- ActiveDirectoryAuditRule constructors ---'
[System.DirectoryServices.ActiveDirectoryAuditRule].GetConstructors() | ForEach-Object { $_.ToString() }

$everyone = New-Object System.Security.Principal.NTAccount('Everyone')
$rights = [System.DirectoryServices.ActiveDirectoryRights]::WriteProperty
'--- build 3-arg rule ---'
try {
    $rule = New-Object System.DirectoryServices.ActiveDirectoryAuditRule(
        $everyone, $rights,
        [System.Security.AccessControl.AuditFlags]::Success)
    "rule: $rule"
    $entry = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dn")
    $acl = $entry.psbase.ObjectSecurity
    'sddl before: ' + $acl.Sddl
    $acl.AddAuditRule($rule)
    $entry.psbase.ObjectSecurity = $acl
    $entry.psbase.CommitChanges()
    'commit returned without exception'
    $check = (New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dn")).psbase.ObjectSecurity
    'sddl after: ' + $check.Sddl
    'audit count: ' + @($check.GetAuditRules($true,$false,[System.Security.Principal.SecurityIdentifier])).Count
} catch {
    "FAILED: $($_.Exception.Message)"
    $_.ScriptStackTrace
}
'RESULT: SACL_PROBE_DONE'

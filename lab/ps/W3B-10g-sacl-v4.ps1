<#
W3B-10g-sacl-v4.ps1 - SACL write through the nTSecurityDescriptor attribute.

The ObjectSecurity setter commits an empty SACL (S:AI) and drops the ACE;
SetSecurityDescriptorSddlForm with a second S: section is rejected. This probe
builds the full descriptor with the audit ACE inside the existing S: section
and writes the attribute directly, which is the path that survived on this
build.
#>
param([string]$Mac)
$ErrorActionPreference = 'Continue'
$cfg = (Get-ADRootDSE).configurationNamingContext
$dn = "CN=ESC4-Writable,CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$auditAce = '(AU;SAFA;0xD0023;;;WD)'

function Read-Sd([string]$dn) {
    $de = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dn")
    $s = New-Object System.DirectoryServices.DirectorySearcher($de)
    $s.SearchScope = 'Base'; $s.PageSize = 1
    $s.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl -bor
                       [System.DirectoryServices.SecurityMasks]::Sacl -bor
                       [System.DirectoryServices.SecurityMasks]::Owner
    $r = $s.FindOne()
    $bytes = [byte[]]$r.Properties['ntsecuritydescriptor'][0]
    $acl = New-Object System.DirectoryServices.ActiveDirectorySecurity
    $acl.SetSecurityDescriptorBinaryForm($bytes)
    return $acl
}
function Audit-Count([string]$dn) {
    @((Read-Sd $dn).GetAuditRules($true, $false, [System.Security.Principal.SecurityIdentifier])).Count
}

$sddl = (Read-Sd $dn).GetSecurityDescriptorSddlForm('All')
$base = ($sddl -split 'S:')[0]
$target = $base + 'S:AI' + $auditAce
"sddl now   : $sddl"
"target     : $target"
"audit now  : $(Audit-Count $dn)"

$sec = New-Object System.DirectoryServices.ActiveDirectorySecurity
try {
    $sec.SetSecurityDescriptorSddlForm($target, 'All')
    "parsed audit ACEs: $(@($sec.GetAuditRules($true,$false,[System.Security.Principal.SecurityIdentifier])).Count)"
} catch { "parse FAILED: $($_.Exception.Message)"; exit 1 }
$bytes = $sec.GetSecurityDescriptorBinaryForm()
"binary SD length: $($bytes.Length)"

'--- path 1: RefreshCache + Properties[ntSecurityDescriptor].Value = SD object ---'
try {
    $de = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dn")
    [void]$de.RefreshCache([string[]]@('nTSecurityDescriptor'))
    $de.Properties['nTSecurityDescriptor'].Value = $sec
    $de.CommitChanges()
    'commit ok'
} catch { "FAILED: $($_.Exception.Message)" }
"audit after 1: $(Audit-Count $dn)"

if ((Audit-Count $dn) -eq 0) {
'--- path 2: InvokeSet ---'
try {
    $de = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dn")
    [void]$de.RefreshCache([string[]]@('nTSecurityDescriptor'))
    $de.InvokeSet('nTSecurityDescriptor', $bytes)
    $de.CommitChanges()
    'commit ok'
} catch { "FAILED: $($_.Exception.Message)" }
"audit after 2: $(Audit-Count $dn)"
}

if ((Audit-Count $dn) -eq 0) {
'--- path 3: Invoke(Put) ---'
try {
    $de = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dn")
    [void]$de.Invoke('Put', @('nTSecurityDescriptor', $bytes))
    $de.CommitChanges()
    'commit ok'
} catch { "FAILED: $($_.Exception.Message)" }
"audit after 3: $(Audit-Count $dn)"
}

"sddl final : $((Read-Sd $dn).GetSecurityDescriptorSddlForm('All'))"
'RESULT: SACL_V4_DONE'

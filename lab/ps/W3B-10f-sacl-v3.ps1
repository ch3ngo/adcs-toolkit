<#
W3B-10f-sacl-v3.ps1 - three SACL write paths, measured.

A: full SDDL with an explicit audit ACE, loaded with
   SetSecurityDescriptorSddlForm(...,'All') and committed through the
   ObjectSecurity setter.
B: dsacls /A (audit) directly.
C: dsacls /S /A variants, to settle the syntax.
#>
param([string]$Mac)
$ErrorActionPreference = 'Continue'
$cfg = (Get-ADRootDSE).configurationNamingContext
$dn = "CN=ESC4-Writable,CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$auditAce = '(AU;SAFA;0xD0023;;;WD)'

'--- dsacls help, audit + SACL switches ---'
(& dsacls /? 2>&1) | Select-String -Pattern '/A |/S |audit|Audit|SACL' | ForEach-Object { "  $_" }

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
"audit before: $(Audit-Count $dn)"

'--- attempt A: explicit audit ACE in SDDL (All) ---'
$sddl = (Read-Sd $dn).GetSecurityDescriptorSddlForm('All')
$target = $sddl + 'S:' + $auditAce
"target: $target"
try {
    $sec = New-Object System.DirectoryServices.ActiveDirectorySecurity
    $sec.SetSecurityDescriptorSddlForm($target, 'All')
    "in-memory audit: $(@($sec.GetAuditRules($true,$false,[System.Security.Principal.SecurityIdentifier])).Count)"
    $de = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dn")
    $de.psbase.ObjectSecurity = $sec
    $de.psbase.CommitChanges()
    'commit ok'
} catch { "FAILED: $($_.Exception.Message)" }
"audit after A: $(Audit-Count $dn)"
"sddl after A: $((Read-Sd $dn).GetSecurityDescriptorSddlForm('All'))"

'--- attempt B: dsacls /A ---'
$res = & dsacls $dn /A "Everyone:WP" 2>&1
"dsacls /A exit: $LASTEXITCODE"
$res | ForEach-Object { "  dsacls> $_" }
"audit after B: $(Audit-Count $dn)"

'--- attempt C: dsacls /S /A without quotes ---'
$res = & dsacls $dn /S /A Everyone:WP 2>&1
"dsacls /S /A exit: $LASTEXITCODE"
$res | ForEach-Object { "  dsacls> $_" }
"audit after C: $(Audit-Count $dn)"

'RESULT: SACL_V3_DONE'

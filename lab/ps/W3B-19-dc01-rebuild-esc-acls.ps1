<#
W3B-19-dc01-rebuild-esc-acls.ps1
Wave 3 block 2b: rebuild the ESC5/ESC14 object ACEs from scratch with the
correct schemaIDGUIDs, after 2A-02 was found to byte-swap them.

Why this exists: ps/2A-02 read schemaIDGUID as a byte[] in NDR little-endian
order and rebuilt a hex string from the bytes, which reverses the first three
GUID fields. Every run of the old 2A-02 therefore planted ACEs for GUIDs that
exist nowhere in the schema. Running it again in block 2b added a second set of
dead ACEs on top of the repaired ones.

This script:
  1. removes every non-inherited ACE for LAB\alice, LAB\bob, LAB\carol that
     carries an object type on the affected objects (the correct and the dead
     ones alike),
  2. re-adds the intended set using [guid][byte[]]schemaIDGUID,
  3. prints the final state with the GUIDs resolved to attribute names.

Objects: NTAuthCertificates, the CA's Enrollment Services object, the
Certificate Templates container, and CN=Bob (ESC14). GenericAll on CN=CA01 is
left alone: it has no object type and is created by 2A-02 correctly.

Run on DC01 as Administrator.
#>

param([string]$Mac, [string]$OutDir = 'C:\lab\export\esc5')

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Import-Module ActiveDirectory
$cfg = (Get-ADRootDSE).configurationNamingContext
$schema = (Get-ADRootDSE).schemaNamingContext
$pks = "CN=Public Key Services,CN=Services,$cfg"
$ntauth = "CN=NTAuthCertificates,$pks"
$es = "CN=LAB-CA01-CA,CN=Enrollment Services,$pks"
$tpl = "CN=Certificate Templates,$pks"
$bobDn = 'CN=Bob,CN=Users,DC=lab,DC=local'
$out = New-Object System.Collections.Generic.List[string]
function L { param([string]$s) $out.Add($s); Write-Host $s }

L "=== ESC ACL rebuild on $env:COMPUTERNAME at $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') ==="

function Get-SchemaGuid([string]$LdapName, [switch]$IsClass) {
    $filter = if ($IsClass) { "(lDAPDisplayName=$LdapName)" } else { "(lDAPDisplayName=$LdapName)" }
    $o = Get-ADObject -SearchBase $schema -LDAPFilter $filter -Properties schemaIDGUID
    if (-not $o) { throw "schema object not found: $LdapName" }
    return [guid][byte[]]$o.schemaIDGUID
}

$guidCaCert = Get-SchemaGuid 'cACertificate'
$guidCaTemplates = Get-SchemaGuid 'certificateTemplates'
$guidAltSecId = Get-SchemaGuid 'altSecurityIdentities'
$guidMail = Get-SchemaGuid 'mail'
$guidTemplateClass = Get-SchemaGuid 'pKICertificateTemplate' -IsClass

L ("cACertificate            {0}" -f $guidCaCert)
L ("certificateTemplates     {0}" -f $guidCaTemplates)
L ("altSecurityIdentities    {0}" -f $guidAltSecId)
L ("mail                     {0}" -f $guidMail)
L ("pKICertificateTemplate   {0}" -f $guidTemplateClass)

# Every schema GUID, so the printout can name an ACE that uses one.
$schemaMap = @{}
foreach ($o in Get-ADObject -SearchBase $schema -LDAPFilter '(schemaIDGUID=*)' -Properties lDAPDisplayName,schemaIDGUID) {
    $schemaMap[[guid][byte[]]$o.schemaIDGUID] = $o.lDAPDisplayName
}

$principals = @('LAB\alice', 'LAB\bob', 'LAB\carol')
$principalSids = @{}
foreach ($p in $principals) {
    $principalSids[$p] = (New-Object System.Security.Principal.NTAccount($p)).Translate([System.Security.Principal.SecurityIdentifier]).Value
}

function Clean-ObjectAces([string]$dn) {
    $entry = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dn")
    $acl = $entry.psbase.ObjectSecurity
    $removed = 0
    foreach ($a in @($acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))) {
        if ($a -isnot [System.DirectoryServices.ActiveDirectoryAccessRule]) { continue }
        if ($principalSids.Values -notcontains $a.IdentityReference.Value) { continue }
        if ($a.ObjectType -eq [guid]::Empty) { continue }   # GenericAll stays
        [void]$acl.RemoveAccessRule($a); $removed++
    }
    $entry.psbase.ObjectSecurity = $acl
    $entry.psbase.CommitChanges()
    L ("clean  {0}: removed {1} object-typed ACE(s)" -f $dn, $removed)
}

function Add-ObjectAce([string]$dn, [string]$trustee, [string]$rights, [guid]$objectGuid) {
    $entry = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dn")
    $acl = $entry.psbase.ObjectSecurity
    $sid = New-Object System.Security.Principal.SecurityIdentifier($principalSids[$trustee])
    $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
        $sid, ([System.DirectoryServices.ActiveDirectoryRights]$rights),
        [System.Security.AccessControl.AccessControlType]::Allow,
        $objectGuid, [System.DirectoryServices.ActiveDirectorySecurityInheritance]::None,
        [guid]::Empty)
    $acl.AddAccessRule($ace)
    $entry.psbase.ObjectSecurity = $acl
    $entry.psbase.CommitChanges()
    L ("grant  {0} {1} {2} on {3}" -f $trustee, $rights, $objectGuid, $dn)
}

function Show-Aces([string]$dn) {
    $sd = (Get-ADObject -Identity $dn -Properties nTSecurityDescriptor).nTSecurityDescriptor
    L ("ACL {0}" -f $dn)
    foreach ($a in $sd.Access) {
        if ($a.IsInherited) { continue }
        $sid = try { $a.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { "$($a.IdentityReference)" }
        if ($principalSids.Values -notcontains $sid) { continue }
        $objName = '<all attributes>'
        if ($a.ObjectType -ne [guid]::Empty) {
            $objName = if ($schemaMap.ContainsKey($a.ObjectType)) { "$($schemaMap[$a.ObjectType]) ($($a.ObjectType))" } else { "UNRESOLVED $($a.ObjectType)" }
        }
        L ("  {0,-12} rights=0x{1:X8} {2}" -f $a.IdentityReference, [int]$a.ActiveDirectoryRights, $objName)
    }
}

foreach ($dn in @($ntauth, $es, $tpl, $bobDn)) { Clean-ObjectAces $dn }

Add-ObjectAce $ntauth 'LAB\bob' 'WriteProperty' $guidCaCert
Add-ObjectAce $es 'LAB\carol' 'WriteProperty' $guidCaTemplates
Add-ObjectAce $tpl 'LAB\carol' 'CreateChild' $guidTemplateClass
Add-ObjectAce $bobDn 'LAB\alice' 'WriteProperty' $guidAltSecId
Add-ObjectAce $bobDn 'LAB\alice' 'WriteProperty' $guidMail

L ''
L '--- final state ---'
foreach ($dn in @($ntauth, $es, $tpl, $bobDn, 'CN=CA01,CN=Computers,DC=lab,DC=local')) { Show-Aces $dn }

$out | Set-Content -Path "$OutDir\esc-acls-rebuilt.txt" -Encoding UTF8
Write-Host 'RESULT: ESC_ACLS_REBUILT'

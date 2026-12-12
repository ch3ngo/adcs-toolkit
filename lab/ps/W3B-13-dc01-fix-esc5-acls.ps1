<#
W3B-13-dc01-fix-esc5-acls.ps1
Wave 3 block 2: repair the ESC5 object ACEs and answer open question 10.

Finding: the wave 2A ACLs targeted GUIDs that do not exist in this schema, so
they grant nothing and every ESC5 sub-case was silently dead:
  - bob   WriteProperty 327996bf-e60d-d011-a285-00aa003049e2 (no such attribute)
  - carol WriteProperty b1c5392a-6089-d111-aebc-0000f80367c1 (no such attribute)
The real schemaIDGUIDs (queried from CN=Schema) are:
  - cACertificate       bf967932-0de6-11d0-a285-00aa003049e2
  - certificateTemplates 2a39c5b1-8960-11d1-aebc-0000f80367c1

This script records the broken state, removes the dead ACEs, re-creates them
with the correct GUIDs using dsacls, and tests whether dsacls also accepts the
attribute display name (Q10).

Runs on DC01 as the local Administrator (= domain Administrator).
#>

param([string]$Mac, [string]$OutDir = 'C:\lab\export\esc5')

$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Import-Module ActiveDirectory
$cfg = (Get-ADRootDSE).configurationNamingContext
$ntauth = "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,$cfg"
$tpl = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$es = "CN=LAB-CA01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg"
$out = New-Object System.Collections.Generic.List[string]
function L { param([string]$s) $out.Add($s); Write-Host $s }
function Convert-Guid($b) { ([guid][byte[]]$b).ToString() }

$guidCa = 'bf967932-0de6-11d0-a285-00aa003049e2'
$guidTplAttr = '2a39c5b1-8960-11d1-aebc-0000f80367c1'
$cls = Get-ADObject -SearchBase (Get-ADRootDSE).schemaNamingContext -LDAPFilter '(lDAPDisplayName=pKICertificateTemplate)' -Properties schemaIDGUID
$guidTplClass = Convert-Guid $cls.schemaIDGUID

L "=== ESC5 ACL repair on $env:COMPUTERNAME at $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') ==="
L "cACertificate        $guidCa"
L "certificateTemplates $guidTplAttr"
L "pKICertificateTemplate class $guidTplClass"

function Show-Acl([string]$dn) {
    $sd = (Get-ADObject -Identity $dn -Properties nTSecurityDescriptor).nTSecurityDescriptor
    L ("ACL {0}" -f $dn)
    foreach ($a in $sd.Access) {
        if ($a.IsInherited) { continue }
        $obj = '<none>'; if ($a.ObjectType -ne [guid]::Empty) { $obj = $a.ObjectType.ToString() }
        $iobj = '<none>'; if ($a.InheritedObjectType -ne [guid]::Empty) { $iobj = $a.InheritedObjectType.ToString() }
        L ("  {0,-5} {1,-30} rights=0x{2:X8} obj={3} inhObj={4}" -f $a.AccessControlType,
            $a.IdentityReference, [int]$a.ActiveDirectoryRights, $obj, $iobj)
    }
}

L ''
L '--- state as built by wave 2A (broken) ---'
Show-Acl $ntauth
Show-Acl $es
Show-Acl $tpl

# remove the dead ACEs (match on the bogus GUID, so a correct ACE is not touched)
function Remove-DeadAce([string]$dn, [string]$trustee, [string]$guid) {
    $entry = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dn")
    $acl = $entry.psbase.ObjectSecurity
    $sid = (New-Object System.Security.Principal.NTAccount($trustee)).Translate([System.Security.Principal.SecurityIdentifier])
    $n = 0
    foreach ($a in @($acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))) {
        if ($a.IdentityReference.Value -eq $sid.Value -and $a.ObjectType.ToString() -eq $guid) {
            [void]$acl.RemoveAccessRule($a); $n++
        }
    }
    $entry.psbase.ObjectSecurity = $acl
    $entry.psbase.CommitChanges()
    L ("removed {0} dead ACE(s) for {1} on {2}" -f $n, $trustee, $dn)
}
Remove-DeadAce $ntauth 'LAB\bob' '327996bf-e60d-d011-a285-00aa003049e2'
Remove-DeadAce $es 'LAB\carol' 'b1c5392a-6089-d111-aebc-0000f80367c1'
Remove-DeadAce $tpl 'LAB\carol' 'a29c20e5-ba3b-d211-90cc-00c04fd91ab1'

L ''
L '--- dsacls re-create with the correct GUIDs ---'
$steps = @(
    @{ Dn = $ntauth; Desc = 'bob WP cACertificate';            Trustee = 'LAB\bob';   Grant = "WP;$guidCa" },
    @{ Dn = $es;     Desc = 'carol WP certificateTemplates';   Trustee = 'LAB\carol'; Grant = "WP;$guidTplAttr" },
    @{ Dn = $tpl;    Desc = 'carol CC pKICertificateTemplate'; Trustee = 'LAB\carol'; Grant = "CC;$guidTplClass" }
)
foreach ($s in $steps) {
    L ("CASE: {0}   dsacls <dn> /G {1}:{2}" -f $s.Desc, $s.Trustee, $s.Grant)
    $res = & dsacls $s.Dn /G "$($s.Trustee):$($s.Grant)" 2>&1
    L ("  dsacls exit: {0}" -f $LASTEXITCODE)
    $res | ForEach-Object { L ("  dsacls> {0}" -f $_) }
}

L ''
L '--- Q10: does dsacls resolve the attribute display name? (test with alice, then remove) ---'
foreach ($pair in @(@{ Dn = $ntauth; Grant = 'WP;cACertificate' }, @{ Dn = $es; Grant = 'WP;certificateTemplates' })) {
    L ("CASE: dsacls <dn> /G LAB\alice:{0}" -f $pair.Grant)
    $res = & dsacls $pair.Dn /G "LAB\alice:$($pair.Grant)" 2>&1
    L ("  dsacls exit: {0}" -f $LASTEXITCODE)
    $res | ForEach-Object { L ("  dsacls> {0}" -f $_) }
    $sd = (Get-ADObject -Identity $pair.Dn -Properties nTSecurityDescriptor).nTSecurityDescriptor
    $alice = (New-Object System.Security.Principal.NTAccount('LAB\alice')).Translate([System.Security.Principal.SecurityIdentifier]).Value
    foreach ($a in @($sd.Access | Where-Object { $_.IdentityReference.Value -eq $alice -and -not $_.IsInherited })) {
        L ("  resulting alice ACE: rights=0x{0:X8} obj={1}" -f [int]$a.ActiveDirectoryRights, $a.ObjectType)
    }
    [void](& dsacls $pair.Dn /R 'LAB\alice' 2>&1)
    $sd2 = (Get-ADObject -Identity $pair.Dn -Properties nTSecurityDescriptor).nTSecurityDescriptor
    $left = @($sd2.Access | Where-Object { $_.IdentityReference.Value -eq $alice -and -not $_.IsInherited }).Count
    L ("  alice ACEs after cleanup: {0}" -f $left)
}

L ''
L '--- final state ---'
Show-Acl $ntauth
Show-Acl $es
Show-Acl $tpl

$out | Set-Content -Path "$OutDir\esc5-acl-repair.txt" -Encoding UTF8
Write-Host 'RESULT: ESC5_ACL_FIX_DONE'

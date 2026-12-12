<#
W3B-14-dc01-esc5-acls-adsi.ps1
Wave 3 block 2: create the ESC5 object ACEs with the correct schemaIDGUIDs
using ADSI (dsacls cannot: see esc5-acl-repair.txt, open question 10).

  bob   NTAuthCertificates   WriteProperty  cACertificate      bf967932-0de6-11d0-a285-00aa003049e2
  carol LAB-CA01-CA (Enroll) WriteProperty  certificateTemplates 2a39c5b1-8960-11d1-aebc-0000f80367c1
  carol Certificate Templates container  CreateChild  pKICertificateTemplate e5209ca2-3bba-11d2-90cc-00c04fd91ab1

Verifies each ACE by reading it back with the resolved GUID.
#>

param([string]$Mac, [string]$OutDir = 'C:\lab\export\esc5')

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Import-Module ActiveDirectory
$cfg = (Get-ADRootDSE).configurationNamingContext
$ntauth = "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,$cfg"
$tpl = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$es = "CN=LAB-CA01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg"
$out = New-Object System.Collections.Generic.List[string]
function L { param([string]$s) $out.Add($s); Write-Host $s }

L "=== ESC5 ACL create (ADSI, correct GUIDs) on $env:COMPUTERNAME at $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') ==="

function Add-ObjectAce {
    param([string]$Dn, [string]$Trustee, [string]$Rights, [string]$ObjectGuid, [string]$InheritedGuid = '00000000-0000-0000-0000-000000000000')
    $entry = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$Dn")
    $acl = $entry.psbase.ObjectSecurity
    $sid = (New-Object System.Security.Principal.NTAccount($Trustee)).Translate([System.Security.Principal.SecurityIdentifier])
    $r = [System.DirectoryServices.ActiveDirectoryRights]$Rights
    $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
        $sid, $r, [System.Security.AccessControl.AccessControlType]::Allow,
        [guid]$ObjectGuid, [System.DirectoryServices.ActiveDirectorySecurityInheritance]::None,
        [guid]$InheritedGuid)
    $acl.AddAccessRule($ace)
    $entry.psbase.ObjectSecurity = $acl
    $entry.psbase.CommitChanges()
    L ("added: {0} {1} obj={2} on {3}" -f $Trustee, $Rights, $ObjectGuid, $Dn)
}

function Show-Aces([string]$Dn) {
    $sd = (Get-ADObject -Identity $Dn -Properties nTSecurityDescriptor).nTSecurityDescriptor
    foreach ($a in $sd.Access) {
        if ($a.IsInherited) { continue }
        if ($a.IdentityReference -notmatch 'bob|carol|alice') { continue }
        L ("  {0,-5} {1,-12} rights=0x{2:X8} obj={3}" -f $a.AccessControlType, $a.IdentityReference,
            [int]$a.ActiveDirectoryRights, $a.ObjectType)
    }
}

Add-ObjectAce -Dn $ntauth -Trustee 'LAB\bob' -Rights 'WriteProperty' -ObjectGuid 'bf967932-0de6-11d0-a285-00aa003049e2'
Add-ObjectAce -Dn $es -Trustee 'LAB\carol' -Rights 'WriteProperty' -ObjectGuid '2a39c5b1-8960-11d1-aebc-0000f80367c1'
Add-ObjectAce -Dn $tpl -Trustee 'LAB\carol' -Rights 'CreateChild' -ObjectGuid 'e5209ca2-3bba-11d2-90cc-00c04fd91ab1'

L ''
L '--- verified state ---'
L 'NTAuthCertificates:'
Show-Aces $ntauth
L 'Enrollment Services child:'
Show-Aces $es
L 'Certificate Templates container:'
Show-Aces $tpl

$out | Set-Content -Path "$OutDir\esc5-acls-applied.txt" -Encoding UTF8
Write-Host 'RESULT: ESC5_ACL_ADSI_DONE'

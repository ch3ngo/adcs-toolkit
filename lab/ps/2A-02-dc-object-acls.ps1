<#
2A-02-dc-object-acls.ps1
Wave 2A: object-level ACL grants that are persistent lab state rather than a
CA toggle.

Grants (one per scenario, deliberately separate so each ESC5 sub-case can be
tested and reverted on its own):

  ESC5-A  bob    WriteProperty cACertificate      on CN=NTAuthCertificates
  ESC5-B  carol  WriteProperty certificateTemplates on the pKIEnrollmentService
  ESC5-B2 carol  CreateChild pKICertificateTemplate on CN=Certificate Templates
  ESC5-C  alice  GenericAll                        on the CA01 computer object
  ESC14-A alice  WriteProperty altSecurityIdentities on CN=Bob
  ESC14-B alice  WriteProperty mail                on CN=Bob

Attribute-level ACEs use the schemaIDGUID of the attribute as ObjectType,
which is what dsacls "WP;;<attr>" writes underneath. The GUID is read from
the schema at run time and printed so the matrix can record it.

Wave 3 block 2b (02/12/2026) confirmed the resolution is correct (it prints
bf967932-0de6-11d0-a285-00aa003049e2, 2a39c5b1-8960-11d1-aebc-0000f80367c1 and
e5209ca2-3bba-11d2-90cc-00c04fd91ab1) and added ps/2A-06-dc-pki-sacl.ps1,
which must run after this script or nothing in this area produces a 5136.

Re-runnable: an ACE that already exists for the same principal, right and
ObjectType is not added twice.

Run on DC01 as Administrator.
#>

param(
    [string]$Mac,
    [switch]$Verify
)

$ErrorActionPreference = 'Stop'
$cfg = (Get-ADRootDSE).configurationNamingContext
$schema = (Get-ADRootDSE).schemaNamingContext
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null

Write-Host "=== 2A-02-dc-object-acls on $env:COMPUTERNAME ==="

function Get-SchemaGuid {
    param([string]$LdapName)
    $o = Get-ADObject -SearchBase $schema -Filter "lDAPDisplayName -eq '$LdapName'" -Properties schemaIDGUID
    if (-not $o) { throw "schema attribute not found: $LdapName" }
    # schemaIDGUID arrives as a byte[] in NDR little-endian order. Casting the
    # byte array to [guid] does the byte swap correctly; rebuilding a hex string
    # from the bytes and parsing it as a GUID reverses the first three fields
    # and produces a GUID that exists nowhere in the schema (the 2A bug fixed
    # in wave 3 block 2b).
    return [guid][byte[]]$o.schemaIDGUID
}

$guidCaCert = Get-SchemaGuid 'cACertificate'
$guidCaTemplates = Get-SchemaGuid 'certificateTemplates'
$guidAltSecId = Get-SchemaGuid 'altSecurityIdentities'
$guidMail = Get-SchemaGuid 'mail'
$guidTemplateClass = [guid][byte[]](Get-ADObject -SearchBase $schema -Filter "lDAPDisplayName -eq 'pKICertificateTemplate'" -Properties schemaIDGUID).schemaIDGUID

Write-Host ("schemaIDGUID cACertificate        = {0}" -f $guidCaCert)
Write-Host ("schemaIDGUID certificateTemplates = {0}" -f $guidCaTemplates)
Write-Host ("schemaIDGUID altSecurityIdentities= {0}" -f $guidAltSecId)
Write-Host ("schemaIDGUID mail                 = {0}" -f $guidMail)
Write-Host ("schemaIDGUID pKICertificateTemplate (class) = {0}" -f $guidTemplateClass)

function Add-ObjectAce {
    param(
        [string]$DN,
        [string]$Principal,
        [string]$Right,          # GenericAll | WriteProperty | CreateChild
        [guid]$ObjectType = [guid]::Empty
    )

    $de = [ADSI]"LDAP://$DN"
    if (-not $de.Path) { throw "object not found: $DN" }
    $sid = (New-Object System.Security.Principal.NTAccount($Principal)).Translate([System.Security.Principal.SecurityIdentifier])

    switch ($Right) {
        'GenericAll'   { $rights = [System.DirectoryServices.ActiveDirectoryRights]::GenericAll }
        'WriteProperty' { $rights = [System.DirectoryServices.ActiveDirectoryRights]::WriteProperty }
        'CreateChild'   { $rights = [System.DirectoryServices.ActiveDirectoryRights]::CreateChild }
        default { throw "unknown right $Right" }
    }

    $acl = $de.ObjectSecurity
    foreach ($a in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ($a.AccessControlType -ne 'Allow') { continue }
        if ($a.IdentityReference.Value -ne $sid.Value) { continue }
        if ($a -isnot [System.DirectoryServices.ActiveDirectoryAccessRule]) { continue }
        if (([int]$a.ActiveDirectoryRights -band [int]$rights) -eq 0) { continue }
        if ($ObjectType -ne [guid]::Empty -and $a.ObjectType -ne $ObjectType) { continue }
        if ($ObjectType -eq [guid]::Empty -and $a.ObjectType -ne [guid]::Empty) { continue }
        Write-Host "  exists : $Principal $Right on $DN"
        return
    }

    if ($ObjectType -ne [guid]::Empty) {
        $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
            $sid, $rights, [System.Security.AccessControl.AccessControlType]::Allow, $ObjectType)
    } else {
        $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
            $sid, $rights, [System.Security.AccessControl.AccessControlType]::Allow)
    }
    if ($Verify) { Write-Host "  MISSING: $Principal $Right on $DN"; return }

    $acl.AddAccessRule($ace)
    $de.ObjectSecurity = $acl
    $de.CommitChanges()
    Write-Host "  granted: $Principal $Right on $DN"
}

$ntauth = "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,$cfg"
$enrollsvc = "CN=LAB-CA01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg"
$tplContainer = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$caComputer = "CN=CA01,CN=Computers,DC=lab,DC=local"
$bobDn = "CN=Bob,CN=Users,DC=lab,DC=local"

Write-Host '--- ESC5 scenario A: NTAuthCertificates cACertificate (bob) ---'
Add-ObjectAce -DN $ntauth -Principal 'LAB\bob' -Right WriteProperty -ObjectType $guidCaCert

Write-Host '--- ESC5 scenario B: publish a template (carol) ---'
Add-ObjectAce -DN $enrollsvc -Principal 'LAB\carol' -Right WriteProperty -ObjectType $guidCaTemplates
Add-ObjectAce -DN $tplContainer -Principal 'LAB\carol' -Right CreateChild -ObjectType $guidTemplateClass

Write-Host '--- ESC5 scenario C: CA computer object (alice) ---'
Add-ObjectAce -DN $caComputer -Principal 'LAB\alice' -Right GenericAll

Write-Host '--- ESC14 A/B: bob attribute write (alice) ---'
Add-ObjectAce -DN $bobDn -Principal 'LAB\alice' -Right WriteProperty -ObjectType $guidAltSecId
Add-ObjectAce -DN $bobDn -Principal 'LAB\alice' -Right WriteProperty -ObjectType $guidMail

Write-Host '--- resulting ACLs (allow ACEs mentioning the lab principals) ---'
function Show-Acl {
    param([string]$DN, [string]$Label)
    $de = [ADSI]"LDAP://$DN"
    $lines = @()
    foreach ($a in $de.ObjectSecurity.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier])) {
        if ($a.AccessControlType -ne 'Allow') { continue }
        try { $n = $a.IdentityReference.Translate([System.Security.Principal.NTAccount]).Value } catch { $n = $a.IdentityReference.Value }
        if ($n -notmatch 'alice|bob|carol') { continue }
        $lines += ("{0} rights=0x{1:X} objectType={2}" -f $n, [int]$a.ActiveDirectoryRights, $a.ObjectType)
    }
    Write-Host ("{0}" -f $Label)
    if ($lines.Count -eq 0) { Write-Host '  (none)' } else { $lines | ForEach-Object { "  $_" } }
}
Show-Acl -DN $ntauth -Label 'CN=NTAuthCertificates'
Show-Acl -DN $enrollsvc -Label 'CN=LAB-CA01-CA (Enrollment Services)'
Show-Acl -DN $tplContainer -Label 'CN=Certificate Templates'
Show-Acl -DN $caComputer -Label 'CN=CA01 (Computers)'
Show-Acl -DN $bobDn -Label 'CN=Bob'

Write-Host "RESULT: OBJECT_ACLS_DONE"

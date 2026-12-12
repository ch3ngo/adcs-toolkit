<#
2A-05-verify-ldap.ps1
Wave 2A verification for the conditions Certipy does not report.

Reads the configuration attribute values straight over LDAP (System.DirectoryServices
DirectorySearcher, not the AD: drive) and prints, for every ESC/H template:

  - the numeric and hex value of flags, msPKI-Enrollment-Flag,
    msPKI-Certificate-Name-Flag, msPKI-RA-Signature, revision
  - the EKU / application policy / issuance policy OIDs
  - the enroll ACEs (principal + whether the Enroll extended right is present)

and, for the object-level conditions:

  - ESC5: the ACEs alice/bob/carol hold on NTAuthCertificates, the
    pKIEnrollmentService, the Certificate Templates container and the CA01
    computer object
  - ESC13: the OID object's msDS-OIDToGroupLink and the linked group with its
    member count and rights
  - ESC14: alice's WriteProperty ACEs on bob (altSecurityIdentities, mail)

Output is ASCII text so it can be stored verbatim as evidence.

Run on DC01 as Administrator.
#>

param([string]$Mac)

$ErrorActionPreference = 'Stop'
$cfg = (Get-ADRootDSE).configurationNamingContext
$domainDn = (Get-ADDomain).DistinguishedName
$out = New-Object System.Collections.Generic.List[string]

function W { param([string]$s = '') $out.Add($s); Write-Host $s }

$root = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$env:USERDNSDOMAIN/RootDSE")
$de = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$cfg")

function Get-Prop {
    param($Entry, [string]$Name)
    if ($Entry.Properties[$Name].Count -eq 0) { return $null }
    if ($Entry.Properties[$Name].Count -eq 1) { return $Entry.Properties[$Name][0] }
    return ($Entry.Properties[$Name] | ForEach-Object { $_ })
}

function Show-Template {
    param([string]$Name)
    $searcher = New-Object System.DirectoryServices.DirectorySearcher($de)
    $searcher.Filter = "(cn=$Name)"
    $searcher.SearchScope = 'Subtree'
    $searcher.SearchRoot = New-Object System.DirectoryServices.DirectoryEntry("LDAP://CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg")
    $searcher.PropertiesToLoad.AddRange(@('cn','displayName','flags','msPKI-Enrollment-Flag','msPKI-Certificate-Name-Flag',
        'msPKI-RA-Signature','msPKI-Template-Schema-Version','revision','msPKI-Cert-Template-OID',
        'pKIExtendedKeyUsage','msPKI-Certificate-Application-Policy','msPKI-Certificate-Policy','nTSecurityDescriptor'))
    $r = $searcher.FindOne()
    if (-not $r) { W "  $Name : NOT FOUND"; return }

    $p = $r.Properties
    $flags = [int]$p['flags'][0]
    $enroll = [int]$p['msPKI-Enrollment-Flag'][0]
    $nameFlag = [int]$p['msPKI-Certificate-Name-Flag'][0]
    $ra = [int]$p['msPKI-RA-Signature'][0]
    W ("{0}" -f $Name)
    W ("  flags                    = {0} (0x{1:X})  IS_CA={2} CROSS_CA={3} DONOTPERSISTINDB={4}" -f `
        $flags, $flags, [bool]($flags -band 0x80), [bool]($flags -band 0x800), [bool]($flags -band 0x1000))
    W ("  msPKI-Enrollment-Flag    = {0} (0x{1:X})  ALLOW_PREV_APPROVAL={2} RENEW_VALIDATE_REENROLL={3} NO_SECURITY_EXTENSION={4} AUTO_ENROLL={5}" -f `
        $enroll, $enroll, [bool]($enroll -band 0x40), [bool]($enroll -band 0x10000), [bool]($enroll -band 0x80000), [bool]($enroll -band 0x20))
    W ("  msPKI-Certificate-Name-Flag = {0} (0x{1:X})  ENROLLEE_SUPPLIES_SUBJECT={2} OLD_CERT_SUPPLIES_SUBJECT={3} SAN_REQUIRE_UPN={4} SAN_REQUIRE_EMAIL={5}" -f `
        $nameFlag, $nameFlag, [bool]($nameFlag -band 0x1), [bool]($nameFlag -band 0x8), [bool]($nameFlag -band 0x02000000), [bool]($nameFlag -band 0x04000000))
    W ("  msPKI-RA-Signature       = {0}" -f $ra)
    W ("  schema version           = {0}   revision = {1}" -f $p['msPKI-Template-Schema-Version'][0], $p['revision'][0])
    W ("  template OID             = {0}" -f $p['msPKI-Cert-Template-OID'][0])
    W ("  pKIExtendedKeyUsage      = {0}" -f (($p['pKIExtendedKeyUsage'] | ForEach-Object { $_ }) -join ', '))
    W ("  msPKI-Certificate-Application-Policy = {0}" -f (($p['msPKI-Certificate-Application-Policy'] | ForEach-Object { $_ }) -join ', '))
    W ("  msPKI-Certificate-Policy = {0}" -f (($p['msPKI-Certificate-Policy'] | ForEach-Object { $_ }) -join ', '))

    # Enroll ACEs
    $sd = New-Object System.DirectoryServices.ActiveDirectorySecurity
    $sd.SetSecurityDescriptorBinaryForm([byte[]]$p['nTSecurityDescriptor'][0])
    $enrollGuid = [guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
    $rights = @()
    foreach ($ace in $sd.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier])) {
        if ($ace.AccessControlType -ne 'Allow') { continue }
        if ($ace -isnot [System.DirectoryServices.ActiveDirectoryAccessRule]) { continue }
        $hasEnroll = ($ace.ObjectType -eq $enrollGuid) -or (([int]$ace.ActiveDirectoryRights -band 0x100) -ne 0)
        $genericAll = (([int]$ace.ActiveDirectoryRights -band 0xF01FF) -eq 0xF01FF)
        if (-not ($hasEnroll -or $genericAll)) { continue }
        try { $n = $ace.IdentityReference.Translate([System.Security.Principal.NTAccount]).Value } catch { $n = $ace.IdentityReference.Value }
        $what = @()
        if ($ace.ObjectType -eq $enrollGuid) { $what += 'Enroll' }
        if ($genericAll) { $what += 'GenericAll' }
        $rights += ("{0} [{1}]" -f $n, ($what -join '+'))
    }
    W ("  enroll/full-control ACEs = {0}" -f $(if ($rights.Count) { $rights -join '; ' } else { '(none)' }))
    W ''
}

W "=== LDAP attribute dump: $env:COMPUTERNAME $(Get-Date -Format s) ==="
W "configurationNamingContext = $cfg"
W ''

W '--- certificate templates ---'
foreach ($t in @('ESC1-SAN','ESC2-AnyPurpose','ESC3-Agent','ESC3-Target','ESC4-Writable','ESC9-NoSecExt',
                 'ESC13-IssuancePolicy','ESC15-V1ESS','ESC17-Web','H1-Flags80','H2-NoPersist','H6-RenewalFlags',
                 'ESC14-CNOnly','ESC14-Mail')) {
    Show-Template -Name $t
}

W '--- ESC13: issuance policy OID link and group ---'
$oidSearch = New-Object System.DirectoryServices.DirectorySearcher($de)
$oidSearch.SearchRoot = New-Object System.DirectoryServices.DirectoryEntry("LDAP://CN=OID,CN=Public Key Services,CN=Services,$cfg")
$oidSearch.Filter = '(msDS-OIDToGroupLink=*)'
$oidSearch.PropertiesToLoad.AddRange(@('cn','displayName','msPKI-Cert-Template-OID','msDS-OIDToGroupLink'))
foreach ($r in $oidSearch.FindAll()) {
    W ("  OID object   = {0}" -f $r.Properties['cn'][0])
    W ("  displayName  = {0}" -f $r.Properties['displayName'][0])
    W ("  template OID = {0}" -f $r.Properties['msPKI-Cert-Template-OID'][0])
    W ("  group link   = {0}" -f $r.Properties['msDS-OIDToGroupLink'][0])
}
$grp = Get-ADGroup 'ESC13-Admins' -Properties Members,GroupScope,GroupCategory
W ("  group        = {0} scope={1} category={2} members={3}" -f $grp.DistinguishedName, $grp.GroupScope, $grp.GroupCategory, $grp.Members.Count)
W ''

W '--- ESC5 / ESC14: object ACEs held by the lab principals ---'
function Show-ObjectAces {
    param([string]$Dn, [string]$Label)
    $entry = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$Dn")
    $sidMap = @{
        alice = (Get-ADUser alice).SID.Value
        bob   = (Get-ADUser bob).SID.Value
        carol = (Get-ADUser carol).SID.Value
    }
    W $Label
    W "  DN = $Dn"
    $any = $false
    foreach ($ace in $entry.ObjectSecurity.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier])) {
        if ($ace.AccessControlType -ne 'Allow') { continue }
        $owner = $null
        foreach ($k in $sidMap.Keys) { if ($ace.IdentityReference.Value -eq $sidMap[$k]) { $owner = $k } }
        if (-not $owner) { continue }
        $any = $true
        W ("  {0,-7} rights=0x{1:X} objectType={2}" -f $owner, [int]$ace.ActiveDirectoryRights, $ace.ObjectType)
    }
    if (-not $any) { W '  (no ACEs for alice/bob/carol)' }
    W ''
}

Show-ObjectAces -Dn "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,$cfg" -Label 'ESC5-A NTAuthCertificates (expect bob WriteProperty cACertificate)'
Show-ObjectAces -Dn "CN=LAB-CA01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg" -Label 'ESC5-B pKIEnrollmentService (expect carol WriteProperty certificateTemplates)'
Show-ObjectAces -Dn "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg" -Label 'ESC5-B2 Certificate Templates container (expect carol CreateChild)'
Show-ObjectAces -Dn "CN=CA01,CN=Computers,$domainDn" -Label 'ESC5-C CA01 computer object (expect alice GenericAll)'
Show-ObjectAces -Dn "CN=Bob,CN=Users,$domainDn" -Label 'ESC14 Bob (expect alice WriteProperty altSecurityIdentities + mail)'

W '--- publish state (pKIEnrollmentService.certificateTemplates) ---'
$svc = Get-ADObject -Identity "CN=LAB-CA01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg" -Properties certificateTemplates
W ("  published = {0}" -f (($svc.certificateTemplates | Sort-Object) -join ', '))
W ("  SubCA published = {0}" -f ($svc.certificateTemplates -contains 'SubCA'))

$out | Out-File 'C:\lab\export\2A-ldap-attributes.txt' -Encoding ASCII
Write-Host 'RESULT: LDAP_VERIFY_DONE'

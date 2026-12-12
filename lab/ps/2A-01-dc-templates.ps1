<#
2A-01-dc-templates.ps1
Wave 2A: create one persistent AD CS certificate template per ESC / hypothesis.

Design:
 - Every template is a full attribute copy of a built-in template (User or
   WebServer) through ADSI, so pKIExpirationPeriod, pKIKeyUsage, CSP list and
   every other binary attribute stay valid. Only the listed attributes are
   overridden afterwards.
 - Each new template gets its own msPKI-Cert-Template-OID under the forest arc
   already in use (...194.1.<n>), plus the matching CN=OID registration object,
   which is what makes the CA accept and load it.
 - revision is bumped to a fixed high value so a re-run is detectable.
 - The DACL is set explicitly: enrolled principals are granted Read + Enroll,
   ESC4 additionally gets alice GenericAll.

Re-runnable: an existing template is left in place (attributes are re-applied,
OID is reused) so the script can repair a half-finished run.

Run on DC01 as Administrator (the local Administrator is the domain
Administrator on the DC).

Parameters:
  -Only <name>   process a single template (used for first-run testing)
  -Verify        only dump the resulting attributes, change nothing
#>

param(
    [string]$Mac,
    [string]$Only,
    [switch]$Verify
)

$ErrorActionPreference = 'Stop'
$LogDir = 'C:\lab\logs'
New-Item -ItemType Directory -Force -Path $LogDir, 'C:\lab\export' | Out-Null

$cfg = (Get-ADRootDSE).configurationNamingContext
$tplBase = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$oidBase = "CN=OID,CN=Public Key Services,CN=Services,$cfg"
$oidPrefix = '1.3.6.1.4.1.311.21.8.1934178.7574290.2703770.4099705.8100017.194.1.'
$domainSid = (Get-ADDomain).DomainSID.Value

Write-Host "=== 2A-01-dc-templates on $env:COMPUTERNAME ==="
Write-Host "cfg=$cfg"
Write-Host "domainSid=$domainSid"

# Right GUIDs
$RIGHT_ENROLL = [GUID]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
$RIGHT_AUTOENROLL = [GUID]'a05b8cc2-17bc-4802-a710-e7c15ab866a2'

# ------------------------------------------------------------------ helpers --
$skipOnCopy = @(
    'distinguishedName','cn','name','objectClass','objectGUID','objectSid',
    'whenCreated','whenChanged','uSNCreated','uSNChanged','dSCorePropagationData',
    'instanceType','nTSecurityDescriptor','canonicalName','msPKI-Cert-Template-OID',
    'revision','displayName','objectCategory','subSchemaSubEntry','currentValue',
    'msDS-ObjectReference','msPKI-Template-Schema-Version'
)

function Get-NextOid {
    param([int]$Start = 100)
    $used = @{}
    Get-ADObject -SearchBase $tplBase -Filter 'objectClass -eq "pKICertificateTemplate"' -Properties 'msPKI-Cert-Template-OID' |
        ForEach-Object {
            $o = $_.'msPKI-Cert-Template-OID'
            if ($o -and $o.StartsWith($oidPrefix)) {
                $n = 0
                if ([int]::TryParse($o.Substring($oidPrefix.Length), [ref]$n)) { $used[$n] = $true }
            }
        }
    $n = $Start
    while ($used.ContainsKey($n)) { $n++ }
    return "$oidPrefix$n"
}

function New-OidObject {
    param([string]$Oid, [string]$DisplayName, [string]$LinkedGroup)

    # The CA names OID objects CN=<last OID arc>.<32 hex chars>, not the OID
    # itself: a full OID exceeds the 64 character RDN limit and AD returns
    # "A constraint violation occurred". Look the object up by its
    # msPKI-Cert-Template-OID value instead of by DN.
    $existing = Get-ADObject -SearchBase $oidBase -Filter "msPKI-Cert-Template-OID -eq '$Oid'" -ErrorAction SilentlyContinue
    if ($existing) {
        $dn = $existing.DistinguishedName
        if ($existing.displayName -ne $DisplayName) {
            Set-ADObject -Identity $dn -Replace @{ displayName = $DisplayName }
        }
        return $dn
    }

    $last = $Oid.Split('.')[-1]
    $suffix = [guid]::NewGuid().ToString('N').ToUpper()
    $dn = "CN=$last.$suffix,$oidBase"
    $container = [ADSI]"LDAP://$oidBase"
    $obj = $container.Create('msPKI-Enterprise-Oid', "CN=$last.$suffix")
    $obj.Properties['displayName'].Value = $DisplayName
    $obj.Properties['msPKI-Cert-Template-OID'].Value = $Oid
    $obj.Properties['flags'].Value = 1
    if ($LinkedGroup) { $obj.Properties['msDS-OIDToGroupLink'].Value = $LinkedGroup }
    $obj.SetInfo()
    Write-Host "  OID object created: $dn"
    return $dn
}

function Copy-Template {
    param(
        [string]$Name,
        [string]$Source,
        [string]$DisplayName
    )
    $dn = "CN=$Name,$tplBase"
    $srcDn = "CN=$Source,$tplBase"

    $probe = [ADSI]"LDAP://$dn"
    $exists = $false
    try { if ($probe.Properties['cn'].Value) { $exists = $true } } catch { }

    if (-not $exists) {
        $src = [ADSI]"LDAP://$srcDn"
        $parent = [ADSI]"LDAP://$tplBase"
        $new = $parent.Create('pKICertificateTemplate', "CN=$Name")
        $copied = 0; $skipped = @()
        foreach ($p in $src.Properties.PropertyNames) {
            if ($skipOnCopy -contains $p) { continue }
            try {
                $vals = $src.Properties[$p].Value
                if ($null -ne $vals) {
                    $new.Properties[$p].Value = $vals
                    $copied++
                }
            } catch {
                $skipped += $p
            }
        }
        if ($skipped.Count -gt 0) { Write-Host ("  skipped attrs: {0}" -f ($skipped -join ',')) }
        $new.SetInfo()
        Write-Host "  created CN=$Name from $Source ($copied attributes copied)"
    } else {
        Write-Host "  exists  CN=$Name (re-applying overrides)"
    }

    if ($DisplayName) {
        $t = [ADSI]"LDAP://$dn"
        $t.Properties['displayName'].Value = $DisplayName
        $t.SetInfo()
    }
    return $dn
}

function Set-TemplateAttr {
    param([string]$DN, [string]$Attr, $Value)
    $t = [ADSI]"LDAP://$DN"
    if ($null -eq $Value) {
        try { $t.Properties[$Attr].Clear() } catch { }
    } else {
        $t.Properties[$Attr].Value = $Value
    }
    $t.SetInfo()
}

function Grant-TemplateAce {
    param(
        [string]$DN,
        [string]$Principal,
        [string]$Right   # Enroll | AutoEnroll | GenericAll | GenericRead
    )
    $t = [ADSI]"LDAP://$DN"
    $sid = (New-Object System.Security.Principal.NTAccount($Principal)).Translate([System.Security.Principal.SecurityIdentifier])
    $acl = $t.ObjectSecurity
    $changed = $false

    if ($Right -eq 'GenericAll') {
        $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
            $sid, [System.DirectoryServices.ActiveDirectoryRights]::GenericAll,
            [System.Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($ace); $changed = $true
    } else {
        # Read + (optionally) Enroll / AutoEnroll
        $read = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
            $sid, [System.DirectoryServices.ActiveDirectoryRights]::GenericRead,
            [System.Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($read); $changed = $true
        if ($Right -in @('Enroll','AutoEnroll')) {
            $en = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
                $sid, [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
                [System.Security.AccessControl.AccessControlType]::Allow, $RIGHT_ENROLL)
            $acl.AddAccessRule($en); $changed = $true
        }
        if ($Right -eq 'AutoEnroll') {
            $ae = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
                $sid, [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
                [System.Security.AccessControl.AccessControlType]::Allow, $RIGHT_AUTOENROLL)
            $acl.AddAccessRule($ae); $changed = $true
        }
    }
    if ($changed) {
        $t.ObjectSecurity = $acl
        $t.CommitChanges()
    }
}

function Get-TemplateAclSummary {
    param([string]$DN)
    $t = [ADSI]"LDAP://$DN"
    $out = @()
    foreach ($ace in $t.ObjectSecurity.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier])) {
        if ($ace.AccessControlType -ne 'Allow') { continue }
        try { $name = $ace.IdentityReference.Translate([System.Security.Principal.NTAccount]).Value }
        catch { $name = $ace.IdentityReference.Value }
        $mask = [int]$ace.ActiveDirectoryRights
        $enroll = ''
        if ($ace -is [System.DirectoryServices.ActiveDirectoryAccessRule]) {
            if ($ace.ObjectType -eq $RIGHT_ENROLL) { $enroll = ' [Enroll]' }
            if ($ace.ObjectType -eq $RIGHT_AUTOENROLL) { $enroll = ' [AutoEnroll]' }
        }
        $out += ("{0} mask=0x{1:X}{2}" -f $name, $mask, $enroll)
    }
    return ($out -join ' | ')
}

# ------------------------------------------------------------ template specs --
# flags / msPKI-Enrollment-Flag / msPKI-Certificate-Name-Flag meanings per
# MS-CRTD 2.4 / 2.19 / 2.26:
#   flags 0x80 CT_FLAG_IS_CA, 0x800 CT_FLAG_IS_CROSS_CA, 0x1000 DONOTPERSISTINDB
#   enroll 0x40 ALLOW_PREVIOUS_APPROVAL, 0x10000 RENEWAL_VALIDATE_REENROLLMENT,
#          0x80000 NO_SECURITY_EXTENSION, 0x20 AUTO_ENROLLMENT
#   name   0x1 ENROLLEE_SUPPLIES_SUBJECT, 0x8 OLD_CERT_SUPPLIES_SUBJECT,
#          0x02000000 SAN_REQUIRE_UPN, 0x04000000 SAN_REQUIRE_EMAIL
$CLIENT_AUTH = '1.3.6.1.5.5.7.3.2'
$SERVER_AUTH = '1.3.6.1.5.5.7.3.1'
$ANY_PURPOSE = '2.5.29.37.0'
$CRA = '1.3.6.1.4.1.311.20.2.1'

$specs = @(
    @{ Name='ESC1-SAN';            Source='WebServer'; Schema=1; Flags=$null;
       NameFlag=0x1;             EnrollFlag=0x0;  RASig=0;
       AppPolicies=@($CLIENT_AUTH); Eku=@($CLIENT_AUTH); Enroll='alice' }
    @{ Name='ESC2-AnyPurpose';     Source='User';      Schema=2; Flags=$null;
       NameFlag=0x82000000;           EnrollFlag=0x0;  RASig=0;
       AppPolicies=@($ANY_PURPOSE); Eku=@($ANY_PURPOSE); Enroll='alice' }
    @{ Name='ESC3-Agent';          Source='User';      Schema=2; Flags=$null;
       NameFlag=0x82000000;           EnrollFlag=0x0;  RASig=0;
       AppPolicies=@($CRA);      Eku=@($CRA);    Enroll='alice' }
    @{ Name='ESC3-Target';         Source='User';      Schema=2; Flags=$null;
       NameFlag=0x82000000;           EnrollFlag=0x0;  RASig=1;
       AppPolicies=@($CLIENT_AUTH); RaPolicies=@($CRA); Eku=@($CLIENT_AUTH); Enroll='Domain Users' }
    @{ Name='ESC4-Writable';       Source='User';      Schema=2; Flags=$null;
       NameFlag=0x82000000;           EnrollFlag=0x0;  RASig=0;
       AppPolicies=@($CLIENT_AUTH); Eku=@($CLIENT_AUTH); Enroll='Domain Users' }
    @{ Name='ESC9-NoSecExt';       Source='User';      Schema=2; Flags=$null;
       NameFlag=0x82000000;      EnrollFlag=0x80000; RASig=0;
       AppPolicies=@($CLIENT_AUTH); Eku=@($CLIENT_AUTH); Enroll='alice' }
    @{ Name='ESC13-IssuancePolicy'; Source='User';     Schema=2; Flags=$null;
       NameFlag=0x82000000;           EnrollFlag=0x0;  RASig=0;
       AppPolicies=@($CLIENT_AUTH); Eku=@($CLIENT_AUTH); Enroll='alice'; IssuancePolicy=$true }
    @{ Name='ESC15-V1ESS';         Source='WebServer'; Schema=1; Flags=$null;
       NameFlag=0x1;             EnrollFlag=0x0;  RASig=0;
       AppPolicies=@($SERVER_AUTH); Eku=@($SERVER_AUTH); Enroll='alice' }
    @{ Name='ESC17-Web';           Source='WebServer'; Schema=1; Flags=$null;
       NameFlag=0x1;             EnrollFlag=0x0;  RASig=0;
       AppPolicies=@($SERVER_AUTH); Eku=@($SERVER_AUTH); Enroll='Domain Users' }
    @{ Name='H1-Flags80';          Source='User';      Schema=2; Flags=0x80;
       NameFlag=$null;           EnrollFlag=0x0;  RASig=0;
       AppPolicies=@($CLIENT_AUTH); Eku=@($CLIENT_AUTH); Enroll='alice' }
    @{ Name='H2-NoPersist';        Source='User';      Schema=2; Flags=0x1000;
       NameFlag=$null;           EnrollFlag=0x0;  RASig=0;
       AppPolicies=@($CLIENT_AUTH); Eku=@($CLIENT_AUTH); Enroll='alice' }
    @{ Name='H6-RenewalFlags';     Source='User';      Schema=2; Flags=$null;
       NameFlag=0x1;             EnrollFlag=0x10040; RASig=0;
       AppPolicies=@($CLIENT_AUTH); Eku=@($CLIENT_AUTH); Enroll='alice' }
    @{ Name='ESC14-CNOnly';        Source='User';      Schema=2; Flags=$null;
       NameFlag=0x0;             EnrollFlag=0x80000; RASig=0;
       AppPolicies=@($CLIENT_AUTH); Eku=@($CLIENT_AUTH); Enroll='Domain Users' }
    @{ Name='ESC14-Mail';          Source='User';      Schema=2; Flags=$null;
       NameFlag=0x04000000;      EnrollFlag=0x80000; RASig=0;
       AppPolicies=@($CLIENT_AUTH); Eku=@($CLIENT_AUTH); Enroll='Domain Users' }
)

# --------------------------------------------------------------------- main --
# ESC13 prerequisites: an OU and an empty universal security group that the
# issuance-policy OID will be linked to. Created before the OID objects so the
# msDS-OIDToGroupLink DN resolves (AD rejects a link to a missing object with
# "There is no such object on the server").
$groupsOu = 'OU=Groups,DC=lab,DC=local'
if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$groupsOu'" -ErrorAction SilentlyContinue)) {
    New-ADOrganizationalUnit -Name 'Groups' -Path 'DC=lab,DC=local' -ProtectedFromAccidentalDeletion $false | Out-Null
    Write-Host "created $groupsOu"
}
if (-not (Get-ADGroup -Filter "Name -eq 'ESC13-Admins'" -ErrorAction SilentlyContinue)) {
    New-ADGroup -Name 'ESC13-Admins' -GroupScope Universal -GroupCategory Security -Path $groupsOu -Description 'ESC13 empty group linked to an issuance policy OID' | Out-Null
    Write-Host 'created group ESC13-Admins (universal, security, empty)'
}
$esc13Members = @(Get-ADGroupMember -Identity 'ESC13-Admins' -ErrorAction SilentlyContinue)
Write-Host "ESC13-Admins member count: $($esc13Members.Count)"

$report = @()

foreach ($s in $specs) {
    if ($Only -and $s.Name -ne $Only) { continue }
    Write-Host "--- $($s.Name) (source $($s.Source)) ---"
    $dn = "CN=$($s.Name),$tplBase"

    if (-not $Verify) {
        Copy-Template -Name $s.Name -Source $s.Source -DisplayName $s.Name | Out-Null
        $t = [ADSI]"LDAP://$dn"

        # Unique template OID, registered under CN=OID
        $oid = $t.Properties['msPKI-Cert-Template-OID'].Value
        if (-not $oid -or -not $oid.StartsWith($oidPrefix)) {
            $oid = Get-NextOid
            Set-TemplateAttr -DN $dn -Attr 'msPKI-Cert-Template-OID' -Value $oid
            Write-Host "  oid=$oid"
        } else {
            Write-Host "  oid=$oid (kept)"
        }
        $linkedGroup = $null
        if ($s.IssuancePolicy) { $linkedGroup = 'CN=ESC13-Admins,OU=Groups,DC=lab,DC=local' }
        New-OidObject -Oid $oid -DisplayName $s.Name -LinkedGroup $linkedGroup | Out-Null

        if ($s.Schema)   { Set-TemplateAttr -DN $dn -Attr 'msPKI-Template-Schema-Version' -Value ([int]$s.Schema) }
        if ($null -ne $s.Flags)      { Set-TemplateAttr -DN $dn -Attr 'flags' -Value ([int]$s.Flags) }
        if ($null -ne $s.NameFlag)   { Set-TemplateAttr -DN $dn -Attr 'msPKI-Certificate-Name-Flag' -Value ([int]$s.NameFlag) }
        if ($null -ne $s.EnrollFlag) { Set-TemplateAttr -DN $dn -Attr 'msPKI-Enrollment-Flag' -Value ([int]$s.EnrollFlag) }
        if ($null -ne $s.RASig)      { Set-TemplateAttr -DN $dn -Attr 'msPKI-RA-Signature' -Value ([int]$s.RASig) }
        if ($s.AppPolicies) { Set-TemplateAttr -DN $dn -Attr 'msPKI-Certificate-Application-Policy' -Value ([string[]]$s.AppPolicies) }
        if ($s.Eku)         { Set-TemplateAttr -DN $dn -Attr 'pKIExtendedKeyUsage' -Value ([string[]]$s.Eku) }
        if ($s.RaPolicies)  { Set-TemplateAttr -DN $dn -Attr 'msPKI-RA-Application-Policies' -Value ([string[]]$s.RaPolicies) }
        if ($s.IssuancePolicy) {
            Set-TemplateAttr -DN $dn -Attr 'msPKI-Certificate-Policy' -Value ([string[]]@($oid))
            Set-TemplateAttr -DN $dn -Attr 'msPKI-Template-Schema-Version' -Value 2
        }
        Set-TemplateAttr -DN $dn -Attr 'revision' -Value 200

        if ($s.Enroll) { Grant-TemplateAce -DN $dn -Principal "LAB\$($s.Enroll)" -Right 'Enroll' }
        if ($s.Name -eq 'ESC4-Writable') { Grant-TemplateAce -DN $dn -Principal 'LAB\alice' -Right 'GenericAll' }
    }

    $o = Get-ADObject -Identity $dn -Properties * -ErrorAction Stop
    $row = [pscustomobject]@{
        Template = $s.Name
        OID      = $o.'msPKI-Cert-Template-OID'
        Schema   = $o.'msPKI-Template-Schema-Version'
        Flags    = $o.flags
        NameFlag = $o.'msPKI-Certificate-Name-Flag'
        EnrollFlag = $o.'msPKI-Enrollment-Flag'
        RASig    = $o.'msPKI-RA-Signature'
        Revision = $o.revision
        EKU      = ($o.pKIExtendedKeyUsage -join ',')
        AppPolicy = ($o.'msPKI-Certificate-Application-Policy' -join ',')
        Policy   = ($o.'msPKI-Certificate-Policy' -join ',')
        ACL      = (Get-TemplateAclSummary -DN $dn)
    }
    $report += $row
    Write-Host ("  schema={0} flags=0x{1:X} nameflag=0x{2:X} enrollflag=0x{3:X} ra={4} rev={5}" -f `
        $row.Schema, [int]$row.Flags, [int]$row.NameFlag, [int]$row.EnrollFlag, $row.RASig, $row.Revision)
    Write-Host ("  eku={0}" -f $row.EKU)
}

Write-Host ''
Write-Host '--- resulting state ---'
$report | Format-List | Out-String -Width 400 | Write-Host
$report | Export-Csv -Path 'C:\lab\export\2A-templates.csv' -NoTypeInformation -Encoding UTF8
Write-Host "RESULT: TEMPLATES_DONE count=$($report.Count)"

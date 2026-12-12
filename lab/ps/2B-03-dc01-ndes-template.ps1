<#
2B-03-dc01-ndes-template.ps1
Wave 2B: create the Intune-style NDES template `NDES-Device` and publish it.

Shape, deliberately the vulnerable one every Intune connector ends up with:
  - copy of User (schema 2, Client Authentication EKU)
  - msPKI-Certificate-Name-Flag = CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT (0x1)
  - Enroll granted to LAB\svc-ndes (the connector account), Domain Users keep
    Read only, so enrollment is only reachable through the connector
  - its own OID under the forest arc, plus the CN=OID registration object,
    exactly as 2A-01 did it (the CA will not load a template without the OID
    object, and the RDN length limit forces CN=<last arc>.<guid>)

Re-runnable: an existing template is reused, its attributes re-applied, its OID
kept, the ACE de-duplicated.

Run on DC01.
#>

param(
    [string]$Mac,
    [string]$Name = 'NDES-Device',
    [string]$Source = 'User',
    [string]$Connector = 'LAB\svc-ndes',
    [string]$CAName = 'LAB-CA01-CA',
    [string]$CAHost = 'CA01.lab.local'
)

$ErrorActionPreference = 'Stop'
$exp = 'C:\lab\export'
New-Item -ItemType Directory -Force -Path $exp, 'C:\lab\logs' | Out-Null
Write-Host "=== 2B-03-dc01-ndes-template on $env:COMPUTERNAME ==="

$cfg = (Get-ADRootDSE).configurationNamingContext
$tplBase = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$oidBase = "CN=OID,CN=Public Key Services,CN=Services,$cfg"
$oidPrefix = '1.3.6.1.4.1.311.21.8.1934178.7574290.2703770.4099705.8100017.194.1.'
$dn = "CN=$Name,$tplBase"

$RIGHT_ENROLL = [GUID]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
$CLIENT_AUTH = '1.3.6.1.5.5.7.3.2'

$skipOnCopy = @(
    'distinguishedName','cn','name','objectClass','objectGUID','objectSid',
    'whenCreated','whenChanged','uSNCreated','uSNChanged','dSCorePropagationData',
    'instanceType','nTSecurityDescriptor','canonicalName','msPKI-Cert-Template-OID',
    'revision','displayName','objectCategory','subSchemaSubEntry','currentValue',
    'msDS-ObjectReference','msPKI-Template-Schema-Version'
)

function Get-NextOid {
    $used = @{}
    Get-ADObject -SearchBase $tplBase -Filter 'objectClass -eq "pKICertificateTemplate"' -Properties 'msPKI-Cert-Template-OID' |
        ForEach-Object {
            $o = $_.'msPKI-Cert-Template-OID'
            if ($o -and $o.StartsWith($oidPrefix)) {
                $n = 0
                if ([int]::TryParse($o.Substring($oidPrefix.Length), [ref]$n)) { $used[$n] = $true }
            }
        }
    $n = 100
    while ($used.ContainsKey($n)) { $n++ }
    return "$oidPrefix$n"
}

function New-OidObject {
    param([string]$Oid, [string]$DisplayName)
    $existing = Get-ADObject -SearchBase $oidBase -Filter "msPKI-Cert-Template-OID -eq '$Oid'" -ErrorAction SilentlyContinue
    if ($existing) {
        if ($existing.displayName -ne $DisplayName) {
            Set-ADObject -Identity $existing.DistinguishedName -Replace @{ displayName = $DisplayName }
        }
        Write-Host "  OID object exists: $($existing.DistinguishedName)"
        return
    }
    $last = $Oid.Split('.')[-1]
    $suffix = [guid]::NewGuid().ToString('N').ToUpper()
    $container = [ADSI]"LDAP://$oidBase"
    $obj = $container.Create('msPKI-Enterprise-Oid', "CN=$last.$suffix")
    $obj.Properties['displayName'].Value = $DisplayName
    $obj.Properties['msPKI-Cert-Template-OID'].Value = $Oid
    $obj.Properties['flags'].Value = 1
    $obj.SetInfo()
    Write-Host "  OID object created: CN=$last.$suffix"
}

# ------------------------------------------------------------- the template --
$probe = [ADSI]"LDAP://$dn"
$exists = $false
try { if ($probe.Properties['cn'].Value) { $exists = $true } } catch { }

if (-not $exists) {
    $src = [ADSI]"LDAP://CN=$Source,$tplBase"
    $parent = [ADSI]"LDAP://$tplBase"
    $new = $parent.Create('pKICertificateTemplate', "CN=$Name")
    $copied = 0
    $skipped = @()
    foreach ($p in $src.Properties.PropertyNames) {
        if ($skipOnCopy -contains $p) { continue }
        try {
            $vals = $src.Properties[$p].Value
            if ($null -ne $vals) { $new.Properties[$p].Value = $vals; $copied++ }
        } catch { $skipped += $p }
    }
    if ($skipped.Count -gt 0) { Write-Host ("  skipped attrs: {0}" -f ($skipped -join ',')) }
    $new.SetInfo()
    Write-Host "  created CN=$Name from $Source ($copied attributes copied)"
} else {
    Write-Host "  exists CN=$Name (re-applying overrides)"
}

$t = [ADSI]"LDAP://$dn"
if (-not $t.Properties['displayName'].Value) {
    $t.Properties['displayName'].Value = $Name
}

$oid = $t.Properties['msPKI-Cert-Template-OID'].Value
if (-not $oid -or -not $oid.StartsWith($oidPrefix)) {
    $oid = Get-NextOid
    $t.Properties['msPKI-Cert-Template-OID'].Value = $oid
    Write-Host "  oid=$oid (allocated)"
} else {
    Write-Host "  oid=$oid (kept)"
}
New-OidObject -Oid $oid -DisplayName $Name

$t.Properties['msPKI-Template-Schema-Version'].Value = 2
$t.Properties['msPKI-Certificate-Name-Flag'].Value = 1        # ENROLLEE_SUPPLIES_SUBJECT
$t.Properties['msPKI-Enrollment-Flag'].Value = 0
$t.Properties['msPKI-RA-Signature'].Value = 0
$t.Properties['msPKI-Certificate-Application-Policy'].Value = [string[]]@($CLIENT_AUTH)
$t.Properties['pKIExtendedKeyUsage'].Value = [string[]]@($CLIENT_AUTH)
$t.Properties['revision'].Value = 200
$t.SetInfo()

# --------------------------------------------------------------------- ACL --
$sid = (New-Object System.Security.Principal.NTAccount($Connector)).Translate([System.Security.Principal.SecurityIdentifier])
$acl = $t.ObjectSecurity
$already = $false
foreach ($ace in $acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier])) {
    if ($ace.IdentityReference -eq $sid -and $ace.AccessControlType -eq 'Allow' -and
        ($ace.ObjectType -eq $RIGHT_ENROLL -or [int]$ace.ActiveDirectoryRights -band 0x10000000)) {
        $already = $true
    }
}
if ($exists -and $already) {
    Write-Host "  Enroll ACE for $Connector already present"
} else {
    $en = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
        $sid, [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
        [System.Security.AccessControl.AccessControlType]::Allow, $RIGHT_ENROLL)
    $acl.AddAccessRule($en)
    $t.ObjectSecurity = $acl
    $t.CommitChanges()
    Write-Host "  granted Enroll to $Connector"
}

# ----------------------------------------------------------------- publish --
$pub = & certutil -config "$CAHost\$CAName" -SetCATemplates "+$Name" 2>&1
$pub | ForEach-Object { "  $_" }
$list = (& certutil -config "$CAHost\$CAName" -catemplates 2>&1) -join [Environment]::NewLine
$published = $list -match [regex]::Escape($Name)

# ------------------------------------------------------------------ report --
$o = Get-ADObject -Identity $dn -Properties * -ErrorAction Stop
$aclLines = @()
foreach ($ace in ([ADSI]"LDAP://$dn").ObjectSecurity.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier])) {
    if ($ace.AccessControlType -ne 'Allow') { continue }
    try { $who = $ace.IdentityReference.Translate([System.Security.Principal.NTAccount]).Value } catch { $who = $ace.IdentityReference.Value }
    $kind = ''
    if ($ace -is [System.DirectoryServices.ActiveDirectoryAccessRule] -and $ace.ObjectType -eq $RIGHT_ENROLL) { $kind = ' [Enroll]' }
    $aclLines += ("{0} mask=0x{1:X}{2}" -f $who, [int]$ace.ActiveDirectoryRights, $kind)
}
$report = @(
    "Template=$Name"
    "DN=$($o.DistinguishedName)"
    "OID=$($o.'msPKI-Cert-Template-OID')"
    "Schema=$($o.'msPKI-Template-Schema-Version')"
    "NameFlag=$($o.'msPKI-Certificate-Name-Flag')"
    "EnrollFlag=$($o.'msPKI-Enrollment-Flag')"
    "RASig=$($o.'msPKI-RA-Signature')"
    "EKU=$(($o.pKIExtendedKeyUsage) -join ',')"
    "AppPolicy=$(($o.'msPKI-Certificate-Application-Policy') -join ',')"
    "Revision=$($o.revision)"
    "Published=$published"
    "ACL: $($aclLines -join ' | ')"
)
Set-Content -Path "$exp\2B-ndes-template.txt" -Value ($report -join [Environment]::NewLine) -Encoding UTF8
$report | ForEach-Object { Write-Host "  $_" }

Write-Host "RESULT: NDES_TEMPLATE_DONE name=$Name oid=$($o.'msPKI-Cert-Template-OID') published=$published"

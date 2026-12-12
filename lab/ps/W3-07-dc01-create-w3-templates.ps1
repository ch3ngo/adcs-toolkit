<#
W3-07-dc01-create-w3-templates.ps1
Wave 3: templates needed to answer the open questions for ESC1/ESC2/ESC3.

Creates (all published on LAB-CA01-CA, alice gets Read+Enroll unless stated):

  Q2  EKU precedence
      W3-EKUConflict-A   schema 2, pKIExtendedKeyUsage=ServerAuth,
                         msPKI-Certificate-Application-Policy=ClientAuth
      W3-EKUConflict-B   schema 2, pKIExtendedKeyUsage=ClientAuth,
                         msPKI-Certificate-Application-Policy=ServerAuth
  Q6  0x800 ALLOW_ENROLL_ON_BEHALF_OF matrix
      W3-800-v1-ra0 / W3-800-v1-ra1 / W3-800-v2-ra0 / W3-800-v2-ra1
      W3-n800-v2-ra0 / W3-n800-v2-ra1 / W3-n800-v1-ra0
      (flag on/off x RA signature 0/1 x schema 1/2; v1+RA1 created too)
  Q5  minimal hand-built template
      W3-Minimal         New-ADObject with the documented minimal attribute
                         set, binary attributes copied from User, DACL set by
                         hand, published with certutil -SetCATemplates +Name

-Recreate forces the copy to be re-created after being disabled/deleted.
-Remove deletes the W3-* templates and their OID objects (cleanup).

Run on DC01 as Administrator.
#>

param(
    [string]$Mac,
    [switch]$Remove,
    [switch]$Disable,
    [string[]]$Only
)

$ErrorActionPreference = 'Stop'
$cfg = (Get-ADRootDSE).configurationNamingContext
$tplBase = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$oidBase = "CN=OID,CN=Public Key Services,CN=Services,$cfg"
$oidPrefix = '1.3.6.1.4.1.311.21.8.1934178.7574290.2703770.4099705.8100017.194.1.'
New-Item -ItemType Directory -Force -Path 'C:\lab\export' | Out-Null

$RIGHT_ENROLL = [GUID]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
$CLIENT_AUTH = '1.3.6.1.5.5.7.3.2'
$SERVER_AUTH = '1.3.6.1.5.5.7.3.1'
$CRA = '1.3.6.1.4.1.311.20.2.1'

$skipOnCopy = @(
    'distinguishedName','cn','name','objectClass','objectGUID','objectSid',
    'whenCreated','whenChanged','uSNCreated','uSNChanged','dSCorePropagationData',
    'instanceType','nTSecurityDescriptor','canonicalName','msPKI-Cert-Template-OID',
    'revision','displayName','objectCategory','subSchemaSubEntry','currentValue',
    'msDS-ObjectReference'
)

function Get-NextOid {
    param([int]$Start = 300)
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
    param([string]$Oid, [string]$DisplayName)
    $existing = Get-ADObject -SearchBase $oidBase -Filter "msPKI-Cert-Template-OID -eq '$Oid'" -ErrorAction SilentlyContinue
    if ($existing) { return $existing.DistinguishedName }
    $last = $Oid.Split('.')[-1]
    $suffix = [guid]::NewGuid().ToString('N').ToUpper()
    $container = [ADSI]"LDAP://$oidBase"
    $obj = $container.Create('msPKI-Enterprise-Oid', "CN=$last.$suffix")
    $obj.Properties['displayName'].Value = $DisplayName
    $obj.Properties['msPKI-Cert-Template-OID'].Value = $Oid
    $obj.Properties['flags'].Value = 1
    $obj.SetInfo()
    return "CN=$last.$suffix,$oidBase"
}

function Copy-Template {
    param([string]$Name, [string]$Source)
    $dn = "CN=$Name,$tplBase"
    $srcDn = "CN=$Source,$tplBase"
    $probe = [ADSI]"LDAP://$dn"
    $exists = $false
    try { if ($probe.Properties['cn'].Value) { $exists = $true } } catch { }
    if (-not $exists) {
        $src = [ADSI]"LDAP://$srcDn"
        $parent = [ADSI]"LDAP://$tplBase"
        $new = $parent.Create('pKICertificateTemplate', "CN=$Name")
        foreach ($p in $src.Properties.PropertyNames) {
            if ($skipOnCopy -contains $p) { continue }
            try {
                $vals = $src.Properties[$p].Value
                if ($null -ne $vals) { $new.Properties[$p].Value = $vals }
            } catch { }
        }
        $new.SetInfo()
        Write-Host "  created CN=$Name from $Source"
    } else {
        Write-Host "  exists  CN=$Name"
    }
    return $dn
}

function Set-Attr {
    param([string]$DN, [string]$Attr, $Value)
    $t = [ADSI]"LDAP://$DN"
    if ($null -eq $Value) {
        try { $t.Properties[$Attr].Clear() } catch { }
    } else {
        $t.Properties[$Attr].Value = $Value
    }
    $t.SetInfo()
}

function Grant-Enroll {
    param([string]$DN, [string]$Principal = 'LAB\alice')
    $t = [ADSI]"LDAP://$DN"
    $sid = (New-Object System.Security.Principal.NTAccount($Principal)).Translate(
        [System.Security.Principal.SecurityIdentifier])
    $acl = $t.ObjectSecurity
    $read = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
        $sid, [System.DirectoryServices.ActiveDirectoryRights]::GenericRead,
        [System.Security.AccessControl.AccessControlType]::Allow)
    $en = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
        $sid, [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
        [System.Security.AccessControl.AccessControlType]::Allow, $RIGHT_ENROLL)
    $acl.AddAccessRule($read); $acl.AddAccessRule($en)
    $t.ObjectSecurity = $acl
    $t.CommitChanges()
}

# publish with the documented certutil syntax
function Publish-Template {
    param([string]$Name)
    $svcDn = "CN=LAB-CA01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg"
    $svc = Get-ADObject -Identity $svcDn -Properties certificateTemplates
    $list = New-Object System.Collections.Generic.List[string]
    foreach ($x in @($svc.certificateTemplates)) { $list.Add($x) }
    if (-not $list.Contains($Name)) {
        $list.Add($Name)
        Set-ADObject -Identity $svcDn -Replace @{ certificateTemplates = [string[]]$list }
        Write-Host "  published $Name via Set-ADObject certificateTemplates"
    } else {
        Write-Host "  already published $Name"
    }
}

$names = @(
    'W3-EKUConflict-A', 'W3-EKUConflict-B',
    'W3-800-v1-ra0', 'W3-800-v1-ra1', 'W3-800-v2-ra0', 'W3-800-v2-ra1',
    'W3-n800-v1-ra0', 'W3-n800-v1-ra1', 'W3-n800-v2-ra0', 'W3-n800-v2-ra1',
    'W3-Minimal'
)
if ($Only) { $names = $names | Where-Object { $Only -contains $_ } }

Write-Host "=== W3-07 on $env:COMPUTERNAME ==="

if ($Remove) {
    foreach ($n in $names) {
        $dn = "CN=$n,$tplBase"
        try {
            $o = Get-ADObject -Identity $dn -Properties 'msPKI-Cert-Template-OID' -ErrorAction Stop
            # unpublish first, else the CA keeps a dangling reference
            $svcDn = "CN=LAB-CA01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg"
            $svc = Get-ADObject -Identity $svcDn -Properties certificateTemplates
            $keep = @($svc.certificateTemplates | Where-Object { $_ -ne $n })
            Set-ADObject -Identity $svcDn -Replace @{ certificateTemplates = [string[]]$keep }
            $oid = $o.'msPKI-Cert-Template-OID'
            Remove-ADObject -Identity $dn -Recursive -Confirm:$false
            Write-Host "  removed template $n"
            if ($oid) {
                $oo = Get-ADObject -SearchBase $oidBase -Filter "msPKI-Cert-Template-OID -eq '$oid'" -ErrorAction SilentlyContinue
                if ($oo) { Remove-ADObject -Identity $oo.DistinguishedName -Confirm:$false; Write-Host "  removed OID object for $oid" }
            }
        } catch { Write-Host "  absent  $n" }
    }
    Write-Host 'RESULT: W3_TEMPLATES_REMOVED'
    return
}

if ($Disable) {
    foreach ($n in $names) {
        $dn = "CN=$n,$tplBase"
        try {
            $svcDn = "CN=LAB-CA01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg"
            $svc = Get-ADObject -Identity $svcDn -Properties certificateTemplates
            $keep = @($svc.certificateTemplates | Where-Object { $_ -ne $n })
            Set-ADObject -Identity $svcDn -Replace @{ certificateTemplates = [string[]]$keep }
            Write-Host "  unpublished $n"
        } catch { Write-Host "  skip  $n" }
    }
    Write-Host 'RESULT: W3_TEMPLATES_DISABLED'
    return
}

# --------------------------------------------------------------- create -----
$specs = @(
    @{ Name='W3-EKUConflict-A'; Schema=2; Eku=@($SERVER_AUTH); AppPolicy=@($CLIENT_AUTH); Flag=0x0; RASig=0 },
    @{ Name='W3-EKUConflict-B'; Schema=2; Eku=@($CLIENT_AUTH); AppPolicy=@($SERVER_AUTH); Flag=0x0; RASig=0 },
    @{ Name='W3-800-v1-ra0';    Schema=1; Eku=@($CLIENT_AUTH); AppPolicy=@($CLIENT_AUTH); Flag=0x800; RASig=0 },
    @{ Name='W3-800-v1-ra1';    Schema=1; Eku=@($CLIENT_AUTH); AppPolicy=@($CLIENT_AUTH); Flag=0x800; RASig=1; RaPolicy=@($CRA) },
    @{ Name='W3-800-v2-ra0';    Schema=2; Eku=@($CLIENT_AUTH); AppPolicy=@($CLIENT_AUTH); Flag=0x800; RASig=0 },
    @{ Name='W3-800-v2-ra1';    Schema=2; Eku=@($CLIENT_AUTH); AppPolicy=@($CLIENT_AUTH); Flag=0x800; RASig=1; RaPolicy=@($CRA) },
    @{ Name='W3-n800-v1-ra0';   Schema=1; Eku=@($CLIENT_AUTH); AppPolicy=@($CLIENT_AUTH); Flag=0x0; RASig=0 },
    @{ Name='W3-n800-v1-ra1';   Schema=1; Eku=@($CLIENT_AUTH); AppPolicy=@($CLIENT_AUTH); Flag=0x0; RASig=1; RaPolicy=@($CRA) },
    @{ Name='W3-n800-v2-ra0';   Schema=2; Eku=@($CLIENT_AUTH); AppPolicy=@($CLIENT_AUTH); Flag=0x0; RASig=0 },
    @{ Name='W3-n800-v2-ra1';   Schema=2; Eku=@($CLIENT_AUTH); AppPolicy=@($CLIENT_AUTH); Flag=0x0; RASig=1; RaPolicy=@($CRA) }
)

foreach ($s in $specs) {
    if ($names -notcontains $s.Name) { continue }
    Write-Host "--- $($s.Name) ---"
    $dn = Copy-Template -Name $s.Name -Source 'User'
    $t = [ADSI]"LDAP://$dn"
    $oid = $t.Properties['msPKI-Cert-Template-OID'].Value
    if (-not $oid -or -not $oid.StartsWith($oidPrefix)) {
        $oid = Get-NextOid
        Set-Attr -DN $dn -Attr 'msPKI-Cert-Template-OID' -Value $oid
    }
    New-OidObject -Oid $oid -DisplayName $s.Name | Out-Null
    Set-Attr -DN $dn -Attr 'displayName' -Value $s.Name
    Set-Attr -DN $dn -Attr 'msPKI-Template-Schema-Version' -Value ([int]$s.Schema)
    if ($s.Flag -gt 0) {
        # OR the extra flag onto whatever the source template carried, so the
        # inherited bits (0x1023A on User) stay intact and only 0x800 is added.
        $cur = [int64]([ADSI]"LDAP://$dn").Properties['flags'].Value
        Set-Attr -DN $dn -Attr 'flags' -Value ([int]($cur -bor [int64]$s.Flag))
    }
    Set-Attr -DN $dn -Attr 'msPKI-Certificate-Name-Flag' -Value 0x82000000
    Set-Attr -DN $dn -Attr 'msPKI-Enrollment-Flag' -Value 0
    Set-Attr -DN $dn -Attr 'msPKI-RA-Signature' -Value ([int]$s.RASig)
    Set-Attr -DN $dn -Attr 'pKIExtendedKeyUsage' -Value ([string[]]$s.Eku)
    Set-Attr -DN $dn -Attr 'msPKI-Certificate-Application-Policy' -Value ([string[]]$s.AppPolicy)
    if ($s.RaPolicy) { Set-Attr -DN $dn -Attr 'msPKI-RA-Application-Policies' -Value ([string[]]$s.RaPolicy) }
    else { Set-Attr -DN $dn -Attr 'msPKI-RA-Application-Policies' -Value $null }
    Set-Attr -DN $dn -Attr 'revision' -Value 300
    Grant-Enroll -DN $dn
    Publish-Template -Name $s.Name
    Write-Host ("  schema={0} eku={1} apppolicy={2} rasig={3} flags=0x{4:X}" -f `
        $s.Schema, ($s.Eku -join ','), ($s.AppPolicy -join ','), $s.RASig, $s.Flag)
}

# --------------------------------------------------------- Q5 minimal -------
if ($names -contains 'W3-Minimal') {
    Write-Host '--- W3-Minimal (hand built, New-ADObject) ---'
    $dn = "CN=W3-Minimal,$tplBase"
    $exists = $false
    try { if (([ADSI]"LDAP://$dn").Properties['cn'].Value) { $exists = $true } } catch { }
    if (-not $exists) {
        $src = [ADSI]"LDAP://CN=User,$tplBase"
        # binary / presentation values that cannot be guessed are copied from a
        # stock template; everything else is written by hand.
        $expiration = $src.Properties['pKIExpirationPeriod'].Value
        $overlap = $src.Properties['pKIOverlapPeriod'].Value
        $csps = $src.Properties['pKIDefaultCSPs'].Value
        $keyUsage = $src.Properties['pKIKeyUsage'].Value
        $crit = $src.Properties['pKICriticalExtensions'].Value
        $parent = [ADSI]"LDAP://$tplBase"
        $new = $parent.Create('pKICertificateTemplate', 'CN=W3-Minimal')
        $oid = Get-NextOid
        $new.Properties['displayName'].Value = 'W3-Minimal'
        $new.Properties['flags'].Value = 0x2                  # CT_FLAG_ADD_EMAIL
        $new.Properties['revision'].Value = 100
        $new.Properties['msPKI-Template-Schema-Version'].Value = 2
        $new.Properties['msPKI-Template-Minor-Revision'].Value = 1
        $new.Properties['msPKI-Cert-Template-OID'].Value = $oid
        $new.Properties['msPKI-Certificate-Name-Flag'].Value = 0x82000000
        $new.Properties['msPKI-Enrollment-Flag'].Value = 0
        $new.Properties['msPKI-RA-Signature'].Value = 0
        $new.Properties['msPKI-Private-Key-Flag'].Value = 0x10
        $new.Properties['msPKI-Certificate-Application-Policy'].Value = @($CLIENT_AUTH)
        $new.Properties['pKIExtendedKeyUsage'].Value = @($CLIENT_AUTH)
        $new.Properties['pKIDefaultKeySpec'].Value = 1
        $new.Properties['pKIMaxIssuingDepth'].Value = 0
        if ($keyUsage)   { $new.Properties['pKIKeyUsage'].Value = $keyUsage }
        if ($crit)       { $new.Properties['pKICriticalExtensions'].Value = $crit }
        if ($expiration) { $new.Properties['pKIExpirationPeriod'].Value = $expiration }
        if ($overlap)    { $new.Properties['pKIOverlapPeriod'].Value = $overlap }
        if ($csps)       { $new.Properties['pKIDefaultCSPs'].Value = $csps }
        $new.SetInfo()
        Write-Host "  created by hand with oid=$oid (no source attribute copy)"
        New-OidObject -Oid $oid -DisplayName 'W3-Minimal' | Out-Null
        Grant-Enroll -DN $dn
    } else { Write-Host '  exists  CN=W3-Minimal' }
    Publish-Template -Name 'W3-Minimal'
}

# ------------------------------------------------------------------ report --
$rows = @()
foreach ($n in $names) {
    $dn = "CN=$n,$tplBase"
    try {
        $o = Get-ADObject -Identity $dn -Properties cn, displayName, flags,
            'msPKI-Template-Schema-Version', 'msPKI-Certificate-Name-Flag',
            'msPKI-Enrollment-Flag', 'msPKI-RA-Signature', 'msPKI-Certificate-Application-Policy',
            'msPKI-RA-Application-Policies', 'pKIExtendedKeyUsage',
            'msPKI-Cert-Template-OID' -ErrorAction Stop
        $rows += [pscustomobject]@{
            Template = $n
            Schema = $o.'msPKI-Template-Schema-Version'
            Flags = ('0x{0:X}' -f [int64]$o.flags)
            NameFlag = ('0x{0:X}' -f [int64]$o.'msPKI-Certificate-Name-Flag')
            EnrollFlag = ('0x{0:X}' -f [int64]$o.'msPKI-Enrollment-Flag')
            RASig = $o.'msPKI-RA-Signature'
            EKU = ($o.pKIExtendedKeyUsage -join ',')
            AppPolicy = ($o.'msPKI-Certificate-Application-Policy' -join ',')
            RaPolicy = ($o.'msPKI-RA-Application-Policies' -join ',')
            OID = $o.'msPKI-Cert-Template-OID'
        }
    } catch { Write-Host "  missing $n" }
}
$rows | Format-Table -AutoSize | Out-String -Width 300 | Write-Host
$rows | Export-Csv -Path 'C:\lab\export\W3-created-templates.csv' -NoTypeInformation -Encoding UTF8
Write-Host ("RESULT: W3_TEMPLATES_DONE count={0}" -f $rows.Count)

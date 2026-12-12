<#
w3b10-10-template.ps1
Template control helper for the H6/H7/H9 blocks.

  -Template NAME
  -Snapshot PATH        write current flags/nameFlag/enrollFlag/raSig and the
                        ACL ACEs for -Principal to PATH (JSON)
  -SetFlags N           write msPKI-Certificate-Template.flags (decimal or 0x)
  -SetNameFlag N        msPKI-Certificate-Name-Flag
  -SetEnrollFlag N      msPKI-Enrollment-Flag
  -SetRASig N           msPKI-RA-Signature
  -Create -CloneFrom X  duplicate template X with -Template as the new CN
  -Principal alice      principal used by -RemoveEnroll / -RestoreAces
  -RemoveEnroll         remove the Enroll (ExtendedRight) ACE for -Principal
  -RestoreAces PATH     restore the ACL recorded by -Snapshot
  -Show                 print current values and the principal ACEs

Runs on DC01 (local Administrator is a Domain Admin).
#>
param(
    [Parameter(Mandatory=$true)][string]$Template,
    [string]$CloneFrom,
    [switch]$Create,
    [string]$Snapshot,
    [string]$RestoreAces,
    [string]$Principal = 'alice',
    [switch]$RemoveEnroll,
    [switch]$AddEnroll,
    [switch]$Show,
    [string]$SetFlags,
    [string]$SetNameFlag,
    [string]$SetEnrollFlag,
    [string]$SetRASig
)
$ErrorActionPreference = 'Stop'
$config = (Get-ADRootDSE).ConfigurationNamingContext
$tplBase = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$config"
$dn = "CN=$Template,$tplBase"

function ToInt([string]$s) {
    if ($null -eq $s -or $s -eq '') { return $null }
    if ($s -match '^0x') { return [int64][Convert]::ToInt64($s.Substring(2),16) }
    return [int64]$s
}

function Get-State {
    $t = Get-ADObject -Identity $dn -Properties flags,msPKI-Certificate-Name-Flag,msPKI-Enrollment-Flag,msPKI-RA-Signature,msPKI-Cert-Template-OID,revision,pKIKeyUsage,pKIMaxIssuingDepth
    [pscustomobject]@{
        dn = $t.DistinguishedName
        flags = [int64]$t.flags
        nameFlag = [int64]$t.'msPKI-Certificate-Name-Flag'
        enrollFlag = [int64]$t.'msPKI-Enrollment-Flag'
        raSig = [int64]$t.'msPKI-RA-Signature'
        oid = $t.'msPKI-Cert-Template-OID'
        revision = $t.revision
        keyUsage = if ($t.pKIKeyUsage) { [BitConverter]::ToString($t.pKIKeyUsage) } else { $null }
        depth = $t.pKIMaxIssuingDepth
    }
}

function Show-State {
    $s = Get-State
    Write-Output ("TEMPLATE {0}" -f $Template)
    Write-Output ("  flags={0} (0x{1:X})" -f $s.flags,[int64]$s.flags)
    Write-Output ("  nameFlag={0} (0x{1:X})" -f $s.nameFlag,[int64]$s.nameFlag)
    Write-Output ("  enrollFlag={0} (0x{1:X})" -f $s.enrollFlag,[int64]$s.enrollFlag)
    Write-Output ("  raSig={0} rev={1} oid={2}" -f $s.raSig,$s.revision,$s.oid)
    $acl = Get-Acl "AD:\$dn"
    $acl.Access | Where-Object { $_.IdentityReference -match $Principal } | ForEach-Object {
        Write-Output ("  ACE {0} {1} {2} inherited={3}" -f $_.AccessControlType,$_.IdentityReference,$_.ActiveDirectoryRights,$_.IsInherited)
    }
}

if ($Create) {
    if (-not $CloneFrom) { throw '-Create needs -CloneFrom' }
    $srcDn = "CN=$CloneFrom,$tplBase"
    if (Get-ADObject -Filter "distinguishedName -eq '$dn'" -ErrorAction SilentlyContinue) { throw "target exists: $dn" }
    $src = Get-ADObject $srcDn -Properties *
    $oidBase = '1.3.6.1.4.1.311.21.8.1934178.7574290.2703770.4099705.8100017.194.1.'
    $used = Get-ADObject -SearchBase $tplBase -Filter 'objectClass -eq "pKICertificateTemplate"' -Properties msPKI-Cert-Template-OID |
        ForEach-Object { $_.'msPKI-Cert-Template-OID' }
    $n = 120
    while ($used -contains ($oidBase + $n)) { $n++ }
    $newOid = $oidBase + $n
    $attrs = @{
        'displayName' = $Template
        'flags' = [int]$src.flags
        'msPKI-Certificate-Name-Flag' = [int]$src.'msPKI-Certificate-Name-Flag'
        'msPKI-Enrollment-Flag' = [int]$src.'msPKI-Enrollment-Flag'
        'msPKI-RA-Signature' = [int]$src.'msPKI-RA-Signature'
        'msPKI-Cert-Template-OID' = $newOid
        'revision' = 100
        'pKIDefaultKeySpec' = [int]$src.pKIDefaultKeySpec
        'pKIMaxIssuingDepth' = [int]$src.pKIMaxIssuingDepth
        'pKICriticalExtensions' = $src.pKICriticalExtensions
        'pKIExtendedKeyUsage' = $src.pKIExtendedKeyUsage
        'pKIExpirationPeriod' = $src.pKIExpirationPeriod
        'pKIOverlapPeriod' = $src.pKIOverlapPeriod
        'pKIKeyUsage' = $src.pKIKeyUsage
        'msPKI-Certificate-Application-Policy' = $src.'msPKI-Certificate-Application-Policy'
        'msPKI-Template-Schema-Version' = [int]$src.'msPKI-Template-Schema-Version'
        'msPKI-Template-Minor-Revision' = [int]$src.'msPKI-Template-Minor-Revision'
        'msPKI-Private-Key-Flag' = [int]$src.'msPKI-Private-Key-Flag'
    }
    $attrs = $attrs.GetEnumerator() | Where-Object { $null -ne $_.Value } | ForEach-Object { @{ $_.Key = $_.Value } }
    New-ADObject -Name $Template -Type pKICertificateTemplate -Path $tplBase -OtherAttributes $attrs | Out-Null
    # OID container object
    $oidDn = "CN=$newOid,CN=OID,CN=Public Key Services,CN=Services,$config"
    try {
        New-ADObject -Name $newOid -Type msPKI-Enterprise-Oid -Path "CN=OID,CN=Public Key Services,CN=Services,$config" `
            -OtherAttributes @{ 'msPKI-Cert-Template-OID'=$newOid; 'msPKI-OIDDisplayName'=$Template; 'flags'=1 } | Out-Null
    } catch { Write-Output "OID object: $($_.Exception.Message)" }
    Write-Output ("CREATED {0} oid={1}" -f $dn,$newOid)
}

if ($Snapshot) {
    $s = Get-State
    $acl = Get-Acl "AD:\$dn"
    $aces = $acl.Access | Where-Object { $_.IdentityReference -match $Principal } | ForEach-Object {
        @{ identity=$_.IdentityReference; rights=$_.ActiveDirectoryRights.ToString(); type=$_.AccessControlType.ToString(); inherited=$_.IsInherited }
    }
    [pscustomobject]@{ state=$s; principal=$Principal; aces=@($aces) } | ConvertTo-Json -Depth 6 | Set-Content -Path $Snapshot -Encoding UTF8
    Write-Output ("SNAPSHOT {0} -> {1}" -f $Template,$Snapshot)
}

if ($SetFlags -or $SetNameFlag -or $SetEnrollFlag -or $SetRASig) {
    $map = @{}
    if ($SetFlags) { $map['flags'] = [int](ToInt $SetFlags) }
    if ($SetNameFlag) { $map['msPKI-Certificate-Name-Flag'] = [int](ToInt $SetNameFlag) }
    if ($SetEnrollFlag) { $map['msPKI-Enrollment-Flag'] = [int](ToInt $SetEnrollFlag) }
    if ($SetRASig) { $map['msPKI-RA-Signature'] = [int](ToInt $SetRASig) }
    Set-ADObject -Identity $dn -Replace $map
    Write-Output ("SET {0} -> {1}" -f $Template, ($map.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ' ')
}

if ($RestoreAces) {
    $j = Get-Content $RestoreAces -Raw | ConvertFrom-Json
    $acl = Get-Acl "AD:\$dn"
    # remove current ACEs for the principal that are not inherited
    $current = $acl.Access | Where-Object { $_.IdentityReference -match $j.principal -and -not $_.IsInherited }
    foreach ($a in $current) { $acl.RemoveAccessRuleSpecific($a) }
    foreach ($a in $j.aces) {
        $rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
            (New-Object System.Security.Principal.NTAccount($a.identity)),
            [System.DirectoryServices.ActiveDirectoryRights]$a.rights,
            [System.Security.AccessControl.AccessControlType]$a.type)
        $acl.AddAccessRule($rule)
    }
    Set-Acl -Path "AD:\$dn" -AclObject $acl
    Write-Output ("RESTORED ACES {0} from {1}" -f $Template,$RestoreAces)
}

if ($RemoveEnroll) {
    $acl = Get-Acl "AD:\$dn"
    $targets = $acl.Access | Where-Object { $_.IdentityReference -match $Principal -and $_.ActiveDirectoryRights -match 'ExtendedRight' -and -not $_.IsInherited }
    if (-not $targets) { Write-Output "NO ENROLL ACE for $Principal" }
    foreach ($a in $targets) {
        $acl.RemoveAccessRuleSpecific($a) | Out-Null
        Write-Output ("REMOVED ACE {0} {1}" -f $a.IdentityReference,$a.ActiveDirectoryRights)
    }
    Set-Acl -Path "AD:\$dn" -AclObject $acl
}

if ($AddEnroll) {
    # Certificate Enrollment control access right on pKICertificateTemplate
    $enrollGuid = [guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
    $acl = Get-Acl "AD:\$dn"
    $rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
        (New-Object System.Security.Principal.NTAccount("LAB\$Principal")),
        [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
        [System.Security.AccessControl.AccessControlType]::Allow,
        $enrollGuid)
    $acl.AddAccessRule($rule)
    Set-Acl -Path "AD:\$dn" -AclObject $acl
    Write-Output ("ADDED ENROLL ACE for LAB\{0} ({1})" -f $Principal,$enrollGuid)
}

if ($Show -or -not ($Create -or $Snapshot -or $SetFlags -or $SetNameFlag -or $SetEnrollFlag -or $SetRASig -or $RemoveEnroll -or $AddEnroll -or $RestoreAces)) {
    Show-State
}
Write-Output 'RESULT: W3B10_TEMPLATE_OK'

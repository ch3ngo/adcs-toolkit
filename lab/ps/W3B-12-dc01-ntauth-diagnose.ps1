<#
W3B-12-dc01-ntauth-diagnose.ps1
Wave 3 block 2: why does bob's WriteProperty on cACertificate not let him add a
CA certificate, and what is the correct dsacls syntax (open question 10)?

Experiments, in order:
  1. As Administrator: add the rogue DER to cACertificate, count, then remove
     it again. Proves the write path and the encoding.
  2. dsacls with the candidate object-specific WriteProperty syntaxes for
     LAB\alice on NTAuthCertificates, reading the resulting ACE's objectType
     GUID back each time (Q10).
  3. With the correct ACE in place, write as alice from SRV01 is a separate
     step (W3B-12b), because a DC denies interactive logon to Domain Users.

Runs on DC01 as the local Administrator (= domain Administrator).
#>

param(
    [string]$Mac,
    [string]$DerPath = 'C:\lab\rogue.der',
    [string]$OutDir = 'C:\lab\export\esc5'
)

$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Import-Module ActiveDirectory
$cfg = (Get-ADRootDSE).configurationNamingContext
$ntauth = "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,$cfg"
$tpl = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$es  = "CN=LAB-CA01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg"

$out = New-Object System.Collections.Generic.List[string]
function L { param([string]$s) $out.Add($s); Write-Host $s }
function Convert-Guid($b) {
    if ($null -eq $b) { return '<none>' }
    if ($b -is [guid]) { return $b.ToString() }
    if ($b -is [string]) { return $b }
    return ([guid][byte[]]$b).ToString()
}

L "=== NTAuth write diagnosis on $env:COMPUTERNAME at $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') ==="

L ''
L '--- schema GUIDs ---'
foreach ($a in 'cACertificate','certificateTemplates') {
    $s = Get-ADObject -SearchBase (Get-ADRootDSE).schemaNamingContext -LDAPFilter "(lDAPDisplayName=$a)" -Properties schemaIDGUID
    L ("{0}: {1}" -f $a, (Convert-Guid $s.schemaIDGUID))
}
$cls = Get-ADObject -SearchBase (Get-ADRootDSE).schemaNamingContext -LDAPFilter "(lDAPDisplayName=pKICertificateTemplate)" -Properties schemaIDGUID
L ("pKICertificateTemplate class: {0}" -f (Convert-Guid $cls.schemaIDGUID))

L ''
L '--- experiment 1: Administrator adds the rogue DER ---'
$der = [IO.File]::ReadAllBytes($DerPath)
$before = @((Get-ADObject -Identity $ntauth -Properties cACertificate).cACertificate)
L ("cACertificate count before: {0}" -f $before.Count)
try {
    Set-ADObject -Identity $ntauth -Add @{ cACertificate = $der } -ErrorAction Stop
    L 'ADMIN ADD: SUCCESS'
} catch { L ("ADMIN ADD FAILED: {0}" -f $_.Exception.Message) }
$mid = @((Get-ADObject -Identity $ntauth -Properties cACertificate).cACertificate)
L ("cACertificate count after add: {0}" -f $mid.Count)
try {
    Set-ADObject -Identity $ntauth -Remove @{ cACertificate = $der } -ErrorAction Stop
    L 'ADMIN REMOVE: SUCCESS'
} catch { L ("ADMIN REMOVE FAILED: {0}" -f $_.Exception.Message) }
$after = @((Get-ADObject -Identity $ntauth -Properties cACertificate).cACertificate)
L ("cACertificate count after remove: {0} (back to before: {1})" -f $after.Count, ($after.Count -eq $before.Count))

L ''
L '--- experiment 2: dsacls object-specific syntax, trustee LAB\alice ---'
function Show-AliceAces([string]$dn) {
    $sd = (Get-ADObject -Identity $dn -Properties nTSecurityDescriptor).nTSecurityDescriptor
    $alice = (New-Object System.Security.Principal.NTAccount('LAB\alice')).Translate([System.Security.Principal.SecurityIdentifier]).Value
    $aces = @($sd.Access | Where-Object { $_.IdentityReference.Value -eq $alice -and -not $_.IsInherited })
    if ($aces.Count -eq 0) { return 'NONE' }
    return (($aces | ForEach-Object { "rights=0x{0:X8} obj={1} inh={2}" -f [int]$_.ActiveDirectoryRights, (Convert-Guid $_.ObjectType), (Convert-Guid $_.InheritedObjectType) }) -join ' | ')
}
function Show-Sd([string]$dn) {
    $sd = (Get-ADObject -Identity $dn -Properties nTSecurityDescriptor).nTSecurityDescriptor
    return $sd.Sddl.ToString()
}

$cases = @(
    @{ Target = $ntauth; Desc = 'NTAuth  WP;;cACertificate (research form, two semicolons)'; Args = @('/G', 'LAB\alice:WP;;cACertificate') },
    @{ Target = $ntauth; Desc = 'NTAuth  WP;cACertificate (one semicolon)';                     Args = @('/G', 'LAB\alice:WP;cACertificate') },
    @{ Target = $tpl;    Desc = 'Templates container  CC;pKICertificateTemplate';                Args = @('/G', 'LAB\alice:CC;pKICertificateTemplate') },
    @{ Target = $tpl;    Desc = 'Templates container  CA;pKICertificateTemplate';                Args = @('/G', 'LAB\alice:CA;pKICertificateTemplate') },
    @{ Target = $es;     Desc = 'Enrollment Service  WP;certificateTemplates';                   Args = @('/G', 'LAB\alice:WP;certificateTemplates') }
)

foreach ($c in $cases) {
    L ''
    L ("CASE: {0}" -f $c.Desc)
    $sddlBefore = Show-Sd $c.Target
    $res = & dsacls $c.Target @($c.Args) 2>&1
    L ("  dsacls exit: {0}" -f $LASTEXITCODE)
    $res | ForEach-Object { L ("  dsacls> {0}" -f $_) }
    L ("  resulting alice ACE: {0}" -f (Show-AliceAces $c.Target))
    [void](& dsacls $c.Target /R 'LAB\alice' 2>&1)
    L ("  after /R alice ACE: {0}" -f (Show-AliceAces $c.Target))
    $sddlAfter = Show-Sd $c.Target
    L ("  descriptor restored: {0}" -f ($sddlBefore -eq $sddlAfter))
}

$out | Set-Content -Path "$OutDir\ntauth-diagnose.txt" -Encoding UTF8
Write-Host 'RESULT: NTAUTH_DIAG_DONE'

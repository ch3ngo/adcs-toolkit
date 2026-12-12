<#
W3B-18-dc01-dsacls-q10.ps1 - settle Q10 with a clean, isolated test.

Each case: run dsacls with one form, then read the ACL back and report the
ACE that actually landed (rights and ObjectType GUID). Cleanup after each case.

Fixed 2b: nTSecurityDescriptor.Access yields NTAccount identities, not SIDs, so
every ACE must be resolved through Translate() before comparing. The first
version of this probe compared an NTAccount string to a SID string and reported
"none" for every case.
#>
param([string]$Mac, [string]$OutDir = 'C:\lab\export\esc5')
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$cfg = (Get-ADRootDSE).configurationNamingContext
$pks = "CN=Public Key Services,CN=Services,$cfg"
$ntauth = "CN=NTAuthCertificates,$pks"
$es = "CN=LAB-CA01-CA,CN=Enrollment Services,$pks"
$tpl = "CN=Certificate Templates,$pks"
$bob = 'CN=Bob,CN=Users,DC=lab,DC=local'
$out = New-Object System.Collections.Generic.List[string]
function L { param([string]$s) $out.Add($s); Write-Host $s }

function Resolve-Sid($idref) {
    if ($idref -is [System.Security.Principal.SecurityIdentifier]) { return $idref.Value }
    try { return $idref.Translate([System.Security.Principal.SecurityIdentifier]).Value }
    catch { return [string]$idref }
}

function Show-Principal([string]$dn, [string]$who) {
    $sid = (New-Object System.Security.Principal.NTAccount($who)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    $sd = (Get-ADObject -Identity $dn -Properties nTSecurityDescriptor).nTSecurityDescriptor
    $aces = @($sd.Access | Where-Object { -not $_.IsInherited -and (Resolve-Sid $_.IdentityReference) -eq $sid })
    if ($aces.Count -eq 0) { L "    $who own ACEs: none" }
    foreach ($a in $aces) {
        L ("    {0} rights=0x{1:X8} obj={2} inhObj={3}" -f $a.AccessControlType, [int]$a.ActiveDirectoryRights, $a.ObjectType, $a.InheritedObjectType)
    }
    return $aces.Count
}

function Case([string]$label, [string]$dn, [string]$grant, [string]$who) {
    L ''
    L "CASE: $label"
    L "  cmd: dsacls <dn> /G `"$grant`""
    $res = & dsacls $dn /G $grant 2>&1
    L ("  exit: {0}" -f $LASTEXITCODE)
    $res | Where-Object { $_ -match 'SPECIAL ACCESS|FULL CONTROL|DENY|error|GUID' } | Select-Object -First 3 | ForEach-Object { L ("  > $_") }
    $before = Show-Principal $dn $who
    [void](& dsacls $dn /R $who 2>&1)
    $after = Show-Principal $dn $who
    L ("  -> created: {0}; after /R: {1}" -f $before, $after)
}

L "=== Q10 dsacls forms, isolated, on $env:COMPUTERNAME at $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') ==="

Case 'plain grant, no object type (control)' $bob 'LAB\alice:WP' 'LAB\alice'
Case 'attribute display name (cACertificate)' $ntauth 'LAB\alice:WP;cACertificate' 'LAB\alice'
Case 'attribute display name (certificateTemplates)' $es 'LAB\alice:WP;certificateTemplates' 'LAB\alice'
Case 'schemaIDGUID (cACertificate)' $ntauth 'LAB\alice:WP;bf967932-0de6-11d0-a285-00aa003049e2' 'LAB\alice'
Case 'class display name (CreateChild pKICertificateTemplate)' $tpl 'LAB\alice:CC;pKICertificateTemplate' 'LAB\alice'
Case 'class schemaIDGUID (CreateChild)' $tpl 'LAB\alice:CC;e5209ca2-3bba-11d2-90cc-00c04fd91ab1' 'LAB\alice'

$out | Set-Content -Path "$OutDir\q10-dsacls-isolated.txt" -Encoding UTF8
Write-Host 'RESULT: Q10_ISOLATED_DONE'

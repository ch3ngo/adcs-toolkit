<#
W3B-04-dc01-dsacls-q10.ps1
Wave 3 block 2: open question 10, the dsacls abbreviations for an
object-specific WriteProperty (cACertificate, certificateTemplates) and for
CreateChild on the Certificate Templates container.

Method: apply each candidate syntax with a test trustee that has no rights on
the target (LAB\alice on both objects), read the resulting ACE back with the
resolved object type GUID, remove it, and compare the object's security
descriptor binary before and after the whole run. Nothing is left behind.

The authoritative check is the ObjectType GUID in the ACE against the
schemaIDGUID of the attribute (or the class GUID for CreateChild), not the
dsacls exit code.
#>

param(
    [string]$Mac,
    [string]$Trustee = 'LAB\alice',
    [string]$OutDir = 'C:\lab\export\esc5'
)

$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Import-Module ActiveDirectory

$cfg = (Get-ADRootDSE).configurationNamingContext
$schemaNC = (Get-ADRootDSE).schemaNamingContext
$ntauth = "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,$cfg"
$tplContainer = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$enrollSvc = "CN=LAB-CA01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg"

function Convert-GuidBytes($b) {
    if ($null -eq $b) { return '<none>' }
    if ($b -is [guid]) { return $b.ToString() }
    if ($b -is [string]) { return $b }
    return ([guid][byte[]]$b).ToString()
}
function Get-SchemaGuid([string]$name) {
    $s = Get-ADObject -SearchBase $schemaNC -LDAPFilter "(lDAPDisplayName=$name)" -Properties schemaIDGUID
    Convert-GuidBytes $s.schemaIDGUID
}
function Get-Sd([string]$dn) {
    $sd = (Get-ADObject -Identity $dn -Properties nTSecurityDescriptor).nTSecurityDescriptor
    [pscustomobject]@{
        Sddl = $sd.Sddl
        Base64 = [Convert]::ToBase64String($sd.GetSecurityDescriptorBinaryForm())
        Sd = $sd
    }
}
function Get-TrusteeSid([string]$name) {
    (New-Object System.Security.Principal.NTAccount($name)).Translate([System.Security.Principal.SecurityIdentifier]).Value
}

$out = New-Object System.Collections.Generic.List[string]
function L { param([string]$s) $out.Add($s); Write-Host $s }

$aliceSid = Get-TrusteeSid $Trustee
$guidCaCert = Get-SchemaGuid 'cACertificate'
$guidTplAttr = Get-SchemaGuid 'certificateTemplates'
$guidTplClass = Get-SchemaGuid 'pKICertificateTemplate'

L "=== dsacls syntax test on $env:COMPUTERNAME at $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') ==="
L "trustee            : $Trustee ($aliceSid)"
L "schemaIDGUID cACertificate          : $guidCaCert"
L "schemaIDGUID certificateTemplates   : $guidTplAttr"
L "schemaIDGUID pKICertificateTemplate : $guidTplClass"
L ''

$targets = @(
    @{ Name = 'NTAuthCertificates'; Dn = $ntauth },
    @{ Name = 'Certificate Templates container'; Dn = $tplContainer },
    @{ Name = 'Enrollment Services (LAB-CA01-CA)'; Dn = $enrollSvc }
)

$beforeSnapshot = @{}
foreach ($t in $targets) { $beforeSnapshot[$t.Dn] = (Get-Sd $t.Dn).Base64 }

$cases = @(
    @{ Target='NTAuthCertificates'; Syntax = '/G "' + $Trustee + ':WP;;cACertificate"';                          Note='research esc5.md 10.2 form (two semicolons)' },
    @{ Target='NTAuthCertificates'; Syntax = '/G "' + $Trustee + ':WP;cACertificate"';                           Note='attribute display name, one semicolon' },
    @{ Target='NTAuthCertificates'; Syntax = '/G "' + $Trustee + ':WP;' + $guidCaCert + '"';                     Note='attribute schemaIDGUID, one semicolon' },
    @{ Target='Certificate Templates container'; Syntax = '/G "' + $Trustee + ':CC;pKICertificateTemplate"';     Note='CC = Create Child, class display name' },
    @{ Target='Certificate Templates container'; Syntax = '/G "' + $Trustee + ':CA;pKICertificateTemplate"';     Note='CA abbreviation, class display name' },
    @{ Target='Certificate Templates container'; Syntax = '/G "' + $Trustee + ':CA"';                            Note='CA abbreviation alone' },
    @{ Target='Enrollment Services (LAB-CA01-CA)'; Syntax = '/G "' + $Trustee + ':WP;certificateTemplates"';     Note='research esc5.md 10.3 form, attribute name' },
    @{ Target='Enrollment Services (LAB-CA01-CA)'; Syntax = '/G "' + $Trustee + ':WP;' + $guidTplAttr + '"';     Note='attribute schemaIDGUID' }
)

foreach ($c in $cases) {
    $target = $targets | Where-Object { $_.Name -eq $c.Target }
    $dn = $target.Dn
    L '----------------------------------------------------------------'
    L ("CASE: dsacls <dn> {0}" -f $c.Syntax)
    L ("note: {0}" -f $c.Note)
    $res = & dsacls $dn $c.Syntax 2>&1
    $code = $LASTEXITCODE
    $res | ForEach-Object { L ("  dsacls> {0}" -f $_) }
    L ("  exit code: {0}" -f $code)

    $sd = (Get-Sd $dn).Sd
    $mine = @($sd.Access | Where-Object { $_.IdentityReference.Value -eq $aliceSid -and -not $_.IsInherited })
    if ($mine.Count -eq 0) {
        L '  resulting ACE: NONE for the trustee'
    } else {
        foreach ($a in $mine) {
            L ("  resulting ACE: rights=0x{0:X8} objType={1} inhObjType={2} inherited={3}" -f `
                [int]$a.ActiveDirectoryRights, (Convert-GuidBytes $a.ObjectType),
                (Convert-GuidBytes $a.InheritedObjectType), $a.IsInherited)
            $verdict = 'does not match either GUID'
            if ((Convert-GuidBytes $a.ObjectType) -eq $guidCaCert) { $verdict = 'MATCHES cACertificate schemaIDGUID' }
            elseif ((Convert-GuidBytes $a.ObjectType) -eq $guidTplAttr) { $verdict = 'MATCHES certificateTemplates schemaIDGUID' }
            elseif ((Convert-GuidBytes $a.ObjectType) -eq $guidTplClass) { $verdict = 'MATCHES pKICertificateTemplate class GUID' }
            elseif ((Convert-GuidBytes $a.ObjectType) -eq '<none>') { $verdict = 'no object type: applies to ALL attributes / all child classes' }
            L ("  objectType verdict: {0}" -f $verdict)
        }
    }

    # clean up: remove every non-inherited ACE for the trustee on this object
    $rm = & dsacls $dn /R $Trustee 2>&1
    L ("  cleanup dsacls /R: exit {0}" -f $LASTEXITCODE)
    $rm | ForEach-Object { L ("  cleanup> {0}" -f $_) }
    $after = (Get-Sd $dn).Sd
    $left = @($after.Access | Where-Object { $_.IdentityReference.Value -eq $aliceSid -and -not $_.IsInherited })
    L ("  trustee ACEs remaining after cleanup: {0}" -f $left.Count)
    L ''
}

L '=== descriptor integrity: base64 before vs after the whole test ==='
foreach ($t in $targets) {
    $now = (Get-Sd $t.Dn).Base64
    $same = ($now -eq $beforeSnapshot[$t.Dn])
    L ("{0,-40} identical={1}" -f $t.Name, $same)
    if (-not $same) {
        L ("  before: {0}" -f $beforeSnapshot[$t.Dn])
        L ("  after : {0}" -f $now)
    }
}

$out | Set-Content -Path "$OutDir\q10-dsacls-syntax.txt" -Encoding UTF8
Write-Host 'RESULT: DSACLS_TEST_DONE'

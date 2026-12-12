<#
W3B-03-dc01-esc4-state.ps1
Wave 3 block 2: capture the exact state of a template object before and after
an ESC4 rewrite, so restore fidelity can be compared byte for byte.

Records, per run:
  - every attribute ESC4 and ESC1 care about (plus revision, whenChanged, uSNChanged)
  - the raw nTSecurityDescriptor binary form as base64 (byte-for-byte compare)
  - the SDDL string and the decoded ACE list (trustee, mask, object type)
  - the current owner

Writes C:\lab\export\esc4\state-<Label>.txt and state-<Label>.json.
Read-only.
#>

param(
    [string]$Mac,
    [string]$Template = 'ESC4-Writable',
    [string]$Label = 'before',
    [string]$OutDir = 'C:\lab\export\esc4'
)

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Import-Module ActiveDirectory

$cfg = (Get-ADRootDSE).configurationNamingContext
$dn = "CN=$Template,CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"

$props = @(
    'cn','displayName','description','revision','flags','objectGUID',
    'msPKI-Template-Schema-Version','msPKI-Template-Minor-Revision','msPKI-Cert-Template-OID',
    'msPKI-Certificate-Name-Flag','msPKI-Enrollment-Flag','msPKI-RA-Signature',
    'msPKI-Certificate-Application-Policy','msPKI-RA-Application-Policies','msPKI-Certificate-Policy',
    'pKIExtendedKeyUsage','pKICriticalExtensions','pKIDefaultKeySpec','pKIKeyUsage',
    'pKIMaxIssuingDepth','pKIExpirationPeriod','pKIOverlapPeriod','pKIDefaultCSPs',
    'msPKI-Minimal-Key-Size',
    'whenCreated','whenChanged',
    'uSNCreated','uSNChanged','nTSecurityDescriptor'
)

$o = Get-ADObject -Identity $dn -Properties $props
$sd = $o.nTSecurityDescriptor
$bin = $sd.GetSecurityDescriptorBinaryForm()
$b64 = [Convert]::ToBase64String($bin)

function Convert-GuidBytes($b) {
    if ($null -eq $b) { return '<none>' }
    if ($b -is [guid]) { return $b.ToString() }
    if ($b -is [string]) { return $b }
    return ([guid][byte[]]$b).ToString()
}

$lines = New-Object System.Collections.Generic.List[string]
function L { param([string]$s) $lines.Add($s) }

L "=== ESC4 template state, template=$Template label=$Label ==="
L "host    : $env:COMPUTERNAME"
L "captured: $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') local"
L "dn      : $dn"
L ''
L '--- attributes ---'
foreach ($p in $props) {
    if ($p -eq 'nTSecurityDescriptor') { continue }
    $v = $o.$p
    if ($null -eq $v) { $v = '<absent>' }
    elseif ($v -isnot [string] -and $v -is [System.Collections.IEnumerable]) { $v = (($v | ForEach-Object { "$_" }) -join ', ') }
    L ("{0,-38} : {1}" -f $p, $v)
}
L ''
L '--- security descriptor ---'
L ("sddl            : {0}" -f $sd.Sddl)
L ("owner           : {0}" -f $sd.GetOwner([System.Security.Principal.SecurityIdentifier]).Value)
L ("group           : {0}" -f $sd.GetGroup([System.Security.Principal.SecurityIdentifier]).Value)
L ("binary length   : {0}" -f $bin.Length)
L ("binary base64   : {0}" -f $b64)
L ("binary sha256   : {0}" -f (Get-FileHash -InputStream ([System.IO.MemoryStream]::new($bin)) -Algorithm SHA256).Hash)
L ''
L '--- ACEs (this object only) ---'
foreach ($a in $sd.Access) {
    L ("  {0,-5} {1,-42} rights=0x{2:X8} obj={3} inhObj={4} inherited={5}" -f `
        $a.AccessControlType, $a.IdentityReference, [int]$a.ActiveDirectoryRights, `
        (Convert-GuidBytes $a.ObjectType), (Convert-GuidBytes $a.InheritedObjectType), $a.IsInherited)
}

$txt = "$OutDir\state-$Label.txt"
$lines | Set-Content -Path $txt -Encoding UTF8

$json = [ordered]@{
    template = $Template
    label = $Label
    dn = $dn
    captured = (Get-Date -Format 'dd/MM/yyyy HH:mm:ss')
    attributes = [ordered]@{}
    sddl = $sd.Sddl
    sdBase64 = $b64
    sdSha256 = (Get-FileHash -InputStream ([System.IO.MemoryStream]::new($bin)) -Algorithm SHA256).Hash
}
foreach ($p in $props) {
    if ($p -eq 'nTSecurityDescriptor') { continue }
    $v = $o.$p
    if ($null -eq $v) { $v = $null }
    elseif ($v -isnot [string] -and $v -is [System.Collections.IEnumerable]) { $v = (($v | ForEach-Object { "$_" }) -join ',') }
    $json.attributes[$p] = $v
}
$json | ConvertTo-Json -Depth 4 | Set-Content -Path "$OutDir\state-$Label.json" -Encoding UTF8

Write-Host "wrote $txt"
Write-Host "sd sha256: $($json.sdSha256)"
Write-Host 'RESULT: ESC4_STATE_DONE'

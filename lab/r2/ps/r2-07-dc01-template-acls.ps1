<#
r2-07-dc01-template-acls.ps1
List every certificate template with the meaningful flags, and dump the DACL of
the templates R2 touches (ESC1-SAN, ESC3-Agent, ESC4-Writable, H6-RenewalFlags,
SubCA if present), resolving schemaIDGUIDs.
#>
$ErrorActionPreference = 'Continue'
$out = 'C:\lab\export\r2\07-template-acls.txt'
New-Item -ItemType Directory -Force -Path (Split-Path $out) | Out-Null
$L = New-Object System.Collections.Generic.List[string]
function Say { param([string]$s) $L.Add($s); Write-Host $s }
$cfg = (Get-ADRootDSE).configurationNamingContext
$tplBase = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$schema = (Get-ADRootDSE).schemaNamingContext
$names = @{}
Get-ADObject -SearchBase $schema -LDAPFilter '(schemaIDGUID=*)' -Properties lDAPDisplayName,schemaIDGUID |
  ForEach-Object { $names[[guid][byte[]]$_.schemaIDGUID] = $_.lDAPDisplayName }

Say "`n== all templates =="
$tpls = Get-ADObject -SearchBase $tplBase -LDAPFilter '(objectClass=pKICertificateTemplate)' -Properties displayName,msPKI-Certificate-Name-Flag,msPKI-Enrollment-Flag,msPKI-Template-Schema-Version,msPKI-RA-Signature,flags,msPKI-Cert-Template-OID |
  Sort-Object displayName
Say ("count={0}" -f @($tpls).Count)
foreach ($t in $tpls) {
  Say ("{0,-28} schema={1} nameFlag=0x{2:X8} enrollFlag=0x{3:X8} raSig={4} flags=0x{5:X} oid={6}" -f `
    $t.displayName, $t.'msPKI-Template-Schema-Version', [int]$t.'msPKI-Certificate-Name-Flag', `
    [int]$t.'msPKI-Enrollment-Flag', $t.'msPKI-RA-Signature', [int]$t.flags, $t.'msPKI-Cert-Template-OID')
}

foreach ($name in @('ESC1-SAN','ESC3-Agent','ESC4-Writable','H6-RenewalFlags','SubCA','W3B10-800-v1-ra0')) {
  $dn = "CN=$name,$tplBase"
  Say "`n== DACL: $name =="
  try {
    $o = Get-ADObject $dn -Properties nTSecurityDescriptor -ErrorAction Stop
  } catch { Say 'NOT PRESENT'; continue }
  $acl = $o.nTSecurityDescriptor
  foreach ($ace in $acl.GetAccessRules($true, $true, [System.Security.Principal.NTAccount])) {
    $ot = $ace.ObjectType.ToString()
    if ($ot -eq '00000000-0000-0000-0000-000000000000') { $ot = '<all>' }
    elseif ($names[[guid]$ot]) { $ot = $names[[guid]$ot] }
    $it = $ace.InheritedObjectType.ToString()
    if ($it -eq '00000000-0000-0000-0000-000000000000') { $it = '<all>' }
    elseif ($names[[guid]$it]) { $it = $names[[guid]$it] }
    Say ("  {0,-10} {1,-24} {2,-60} obj={3} inh={4}" -f $ace.AccessControlType, $ace.IdentityReference, $ace.ActiveDirectoryRights, $ot, $it)
  }
}
Say "`nRESULT: R2_TEMPLATE_ACLS_OK"
$L -join "`r`n" | Set-Content -Path $out -Encoding UTF8

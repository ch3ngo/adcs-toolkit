# 52-h9-crossca.ps1 - Row 52: reproduce IS_CROSS_CA quirk on a fresh template.
# Creates R4H-CrossCA from User, sets RA=1, no RA app policy.
# Tests enrollment-agent request with 0x800 off (should fail 0x80094808),
# then with 0x800 on (should issue).
$ErrorActionPreference = 'Stop'
$cfg = (Get-ADRootDSE).configurationNamingContext
$base = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"

$tplName = 'R4H-CrossCA'
$existing = Get-ADObject -SearchBase $base -Filter "name -eq '$tplName'" -ErrorAction SilentlyContinue
if ($existing) {
    "Template $tplName already exists, removing..."
    Remove-ADObject $existing.DistinguishedName -Confirm:$false
}

$source = Get-ADObject -SearchBase $base -Filter "name -eq 'User'" -Properties *
$dn = "CN=$tplName,$base"

$oid = '1.3.6.1.4.1.311.21.8.3222530.5765285.4917518.9510484.14172946.223.194.1.250'

New-ADObject -Name $tplName -Type pKICertificateTemplate -Path $base -OtherAttributes @{
    'displayName' = $tplName
    'flags' = [int]0x1023A
    'msPKI-Cert-Template-OID' = $oid
    'msPKI-Certificate-Name-Flag' = [int]0xA6000000
    'msPKI-Enrollment-Flag' = [int]0x29
    'msPKI-Minimal-Key-Size' = [int]2048
    'msPKI-Private-Key-Flag' = [int]0x10
    'msPKI-RA-Signature' = [int]1
    'msPKI-Template-Schema-Version' = [int]2
    'pKICriticalExtensions' = @('2.5.29.15')
    'pKIDefaultCSPs' = @('1,Microsoft RSA SChannel Cryptographic Provider')
    'pKIDefaultKeySpec' = [int]1
    'pKIExpirationPeriod' = $source.pKIExpirationPeriod
    'pKIKeyUsage' = [byte[]](0xA0, 0x00)
    'pKIMaxIssuingDepth' = [int]0
    'pKIOverlapPeriod' = $source.pKIOverlapPeriod
    'pKIExtendedKeyUsage' = @('1.3.6.1.5.5.7.3.2')
    'revision' = [int]100
}

$acl = Get-Acl "AD:$dn"
$sid_alice = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-21-1111111111-2222222222-3333333333-1103')
$sid_auth = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-11')
$enrollGuid = [guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
$ace1 = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid_alice, 'ExtendedRight', 'Allow', $enrollGuid, 'None')
$ace2 = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid_auth, 'ExtendedRight', 'Allow', $enrollGuid, 'None')
$acl.AddAccessRule($ace1)
$acl.AddAccessRule($ace2)
Set-Acl "AD:$dn" $acl

"=== Template $tplName created ==="
$t = Get-ADObject -Identity $dn -Properties flags,'pKIKeyUsage','pKIMaxIssuingDepth','msPKI-RA-Signature','msPKI-Template-Schema-Version','pKIExtendedKeyUsage','msPKI-RA-Application-Policies'
"flags=0x{0:X} ku={1} depth={2} schema={3} ra_sig={4}" -f [int]$t.flags, (($t.pKIKeyUsage | % { '{0:X2}' -f $_ }) -join ' '), $t.pKIMaxIssuingDepth, $t.'msPKI-Template-Schema-Version', $t.'msPKI-RA-Signature'
"eku=$($t.pKIExtendedKeyUsage -join ';')"
"ra_app_policy=$($t.'msPKI-RA-Application-Policies')"
"NOTE: msPKI-RA-Application-Policies is NOT set (the quirk condition)"

# Publish on CA
$caEntry = Get-ADObject -SearchBase "CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg" -Filter "name -eq 'LAB-CA01-CA'" -Properties certificateTemplates
Set-ADObject $caEntry.DistinguishedName -Add @{certificateTemplates = $tplName}
"=== Published $tplName on LAB-CA01-CA ==="

"~DONE"

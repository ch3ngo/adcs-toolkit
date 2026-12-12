<#
w3b10-01-dump-state.ps1
Read-only snapshot of the objects H6/H7/H9/H11/H12 depend on, before any
change. Runs on DC01 as a domain account (local Administrator is DA here).
#>
$ErrorActionPreference = 'Stop'
$config = (Get-ADRootDSE).ConfigurationNamingContext
$tplBase = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$config"
$names = @('H6-RenewalFlags','ESC-UserArchival','ESC17-Web','ESC1-SAN','User','KeyRecoveryAgent','SubCA')
foreach ($n in $names) {
    $t = Get-ADObject -SearchBase $tplBase -Filter "cn -eq '$n'" -Properties flags,msPKI-Certificate-Name-Flag,msPKI-Enrollment-Flag,msPKI-RA-Signature,pKIMaxIssuingDepth,pKIKeyUsage,msPKI-Cert-Template-OID,displayName,revision
    if (-not $t) { Write-Output "TEMPLATE $n : NOT FOUND"; continue }
    Write-Output ("TEMPLATE {0}" -f $n)
    Write-Output ("  dn={0}" -f $t.DistinguishedName)
    Write-Output ("  flags={0} (0x{1:X})" -f $t.flags, [int]$t.flags)
    Write-Output ("  nameFlag={0} (0x{1:X})" -f $t.'msPKI-Certificate-Name-Flag', [int]$t.'msPKI-Certificate-Name-Flag')
    Write-Output ("  enrollFlag={0} (0x{1:X})" -f $t.'msPKI-Enrollment-Flag', [int]$t.'msPKI-Enrollment-Flag')
    Write-Output ("  raSig={0} oid={1} rev={2}" -f $t.'msPKI-RA-Signature', $t.'msPKI-Cert-Template-OID', $t.revision)
    $sd = (Get-Acl ("AD:\" + $t.DistinguishedName)).Access | ForEach-Object {
        if ($_.IdentityReference -match 'alice|bob|carol|Domain Users') {
            "    ACE {0} {1} {2} inherited={3}" -f $_.AccessControlType, $_.IdentityReference, $_.ActiveDirectoryRights, $_.IsInherited
        }
    }
    $sd | ForEach-Object { Write-Output $_ }
}
$ca = "CN=LAB-CA01-CA,CN=Certification Authorities,CN=Public Key Services,CN=Services,$config"
$caObj = Get-ADObject $ca -Properties nTSecurityDescriptor,displayName
Write-Output "CAOBJECT $($caObj.DistinguishedName)"
$sd = $caObj.nTSecurityDescriptor
Write-Output ("  owner={0}" -f $sd.GetOwner([System.Security.Principal.SecurityIdentifier]).Value)
$sd.DiscretionaryAcl | ForEach-Object {
    $id = try { $_.SecurityIdentifier.Value } catch { '?' }
    Write-Output ("  ACE type={0} sid={1} mask=0x{2:X} inherited={3}" -f $_.AceType, $id, $_.AccessMask, $_.IsInherited)
}
Write-Output "ALICE_SID $((Get-ADUser alice).SID.Value)"
Write-Output "BOB_SID $((Get-ADUser bob).SID.Value)"
Write-Output "DA_SID $((Get-ADGroup 'Domain Admins').SID.Value)"
$kra = "CN=LAB-CA01-CA,CN=KRA,CN=Public Key Services,CN=Services,$config"
$k = Get-ADObject $kra -Properties userCertificate,displayName -ErrorAction SilentlyContinue
if ($k) { Write-Output ("KRA_OBJECT {0} certs={1}" -f $k.DistinguishedName, @($k.userCertificate).Count) } else { Write-Output 'KRA_OBJECT absent' }
Write-Output 'RESULT: W3B10_DUMP_OK'

<#
h13-10-dc-setup.ps1
Wave 3 block 11, H13 harness. Creates three templates by copying User with
NameFlag=1 (enrollee supplies subject) so alice can request them:

  ESC-RevCtl        enrollFlag 0        control, normal CDP/AIA
  ESC-NoRev         enrollFlag 0x4000   NOREVOCATIONINFOINISSUEDCERTS
  ESC-Ocsp400       enrollFlag 0x400   OCSP nocheck candidate
  ESC-Ocsp1000      enrollFlag 0x1000  OCSP nocheck candidate (research value)
  ESC-Ocsp4k        enrollFlag 0x4000 | 0x400 (both bits)

Both OCSP candidates get OCSP Signing EKU 1.3.6.1.5.5.7.3.9.
Run on DC01 as the domain Administrator.
#>
$ErrorActionPreference = 'Stop'
$helper = 'C:\lab\w3b10-12-newtemplate.ps1'
if (-not (Test-Path $helper)) { throw "missing $helper" }
Write-Host "=== h13-10-dc-setup on $env:COMPUTERNAME ==="
& $helper -Name ESC-RevCtl   -Source User -NameFlag 1 -EnrollFlag 0
& $helper -Name ESC-NoRev    -Source User -NameFlag 1 -EnrollFlag 0x4000
& $helper -Name ESC-Ocsp400  -Source User -NameFlag 1 -EnrollFlag 0x400
& $helper -Name ESC-Ocsp1000 -Source User -NameFlag 1 -EnrollFlag 0x1000
& $helper -Name ESC-Ocsp4k   -Source User -NameFlag 1 -EnrollFlag 0x4400

$cfg = (Get-ADRootDSE).configurationNamingContext
$base = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
foreach ($n in 'ESC-Ocsp400','ESC-Ocsp1000','ESC-Ocsp4k') {
    $dn = "CN=$n,$base"
    $t = [ADSI]"LDAP://$dn"
    $t.Properties['pKIExtendedKeyUsage'].Value = @('1.3.6.1.5.5.7.3.9','1.3.6.1.5.5.7.3.2')
    $t.SetInfo()
    Write-Host "EKU set for $n"
}
Get-ADObject -SearchBase $base -Filter 'objectClass -eq "pKICertificateTemplate"' -Properties 'msPKI-Enrollment-Flag','pKIExtendedKeyUsage','msPKI-Cert-Template-OID' |
  Where-Object { $_.Name -like 'ESC-Rev*' -or $_.Name -like 'ESC-NoRev' -or $_.Name -like 'ESC-Ocsp*' } |
  ForEach-Object {
    Write-Host ("TPL {0} enrollFlag={1} eku={2} oid={3}" -f $_.Name,$_.'msPKI-Enrollment-Flag',($_.pKIExtendedKeyUsage -join ','),$_.'msPKI-Cert-Template-OID')
  }
Write-Host 'RESULT: H13_DC_SETUP_OK'

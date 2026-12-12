param([ValidateSet('harden','restore','show')][string]$Action='show')
$ErrorActionPreference='Stop'
$cfg = 'CN=Configuration,DC=lab,DC=local'
$dn = "CN=NDES-Device,CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$t = [ADSI]"LDAP://10.0.0.10/$dn"; $t.GetInfo()
$flag = [int]$t.Properties['msPKI-Certificate-Name-Flag'].Value
Write-Host ("before: msPKI-Certificate-Name-Flag = {0} (0x{1:X})" -f $flag,$flag)
if ($Action -eq 'harden') {
  $new = $flag -band (-bnot 1)
  $t.Properties['msPKI-Certificate-Name-Flag'].Value = $new
  $t.SetInfo()
  Write-Host ("hardened: EnrolleeSuppliesSubject cleared -> {0} (0x{1:X})" -f $new,$new)
} elseif ($Action -eq 'restore') {
  $new = $flag -bor 1
  $t.Properties['msPKI-Certificate-Name-Flag'].Value = $new
  $t.SetInfo()
  Write-Host ("restored: -> {0} (0x{1:X})" -f $new,$new)
}
$t2 = [ADSI]"LDAP://10.0.0.10/$dn"; $t2.GetInfo()
$f2 = [int]$t2.Properties['msPKI-Certificate-Name-Flag'].Value
Write-Host ("after: {0} (0x{1:X})" -f $f2,$f2)
Write-Host "RESULT: H16_HARDEN_OK $Action"

# r4h3c/ps/dc01-template-oid.ps1 - row 54 precondition: the stock User template
# already emits the issuance policy OID before any enrollment. 11/12/2026.
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force 'C:\lab\export' | Out-Null
$out = 'C:\lab\export\r4h3c-template-oid.txt'
$dn  = 'CN=User,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local'
$oid = '1.3.6.1.4.1.311.21.8.1934178.7574290.2703770.4099705.8100017.194.1.200'
$lines = @()
$t = [ADSI]"LDAP://$dn"; $t.GetInfo()
$lines += "template_dn=$dn"
$lines += "schemaVersion=" + ($t.Properties['msPKI-Template-Schema-Version'].Value -join ',')
$lines += "revision=" + ($t.Properties['msPKI-Template-Minor-Revision'].Value -join ',')
$lines += "policies_before=" + ($t.Properties['msPKI-Certificate-Policy'].Value -join ',')
$t.Properties['msPKI-Certificate-Policy'].Value = @($oid)
$t.SetInfo()
$t2 = [ADSI]"LDAP://$dn"; $t2.GetInfo()
$lines += "policies_after=" + ($t2.Properties['msPKI-Certificate-Policy'].Value -join ',')
$lines += "written_oid=$oid"
$lines | Out-File -FilePath $out -Encoding utf8
$lines

$ErrorActionPreference='Continue'
Write-Host "=== h18-10-setup on $env:COMPUTERNAME ==="
$cfg = 'CN=Configuration,DC=lab,DC=local'
$tpl = "CN=User,CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
$oid = '1.3.6.1.4.1.311.21.8.1934178.7574290.2703770.4099705.8100017.194.1.200'

Write-Host '--- ESC13-Admins group ---'
Get-ADGroup -Identity 'ESC13-Admins' -Properties member,groupType,distinguishedName | Format-List Name,DistinguishedName,GroupType,member
Write-Host '--- ESC13-Admins DACL (DCSync?) ---'
$dn = (Get-ADGroup -Identity 'ESC13-Admins').DistinguishedName
(Get-Acl "AD:$dn").Access | ForEach-Object { "{0} {1} {2} inherited={3}" -f $_.IdentityReference,$_.AccessControlType,$_.ActiveDirectoryRights,$_.IsInherited }

Write-Host '--- User template before ---'
$t = [ADSI]"LDAP://10.0.0.10/$tpl"; $t.GetInfo()
Write-Host ("schemaVersion={0} revision={1} nameFlag={2} policies='{3}'" -f $t.Properties['msPKI-Template-Schema-Version'].Value,$t.Properties['revision'].Value,$t.Properties['msPKI-Certificate-Name-Flag'].Value,(($t.Properties['msPKI-Certificate-Policy'].Value) -join ','))

Write-Host '--- add policy OID to User ---'
$t.Properties['msPKI-Certificate-Policy'].Value = @($oid)
$t.SetInfo()
$t2 = [ADSI]"LDAP://10.0.0.10/$tpl"; $t2.GetInfo()
Write-Host ("policies now='{0}'" -f (($t2.Properties['msPKI-Certificate-Policy'].Value) -join ','))
Write-Host 'RESULT: H18_SETUP_OK'

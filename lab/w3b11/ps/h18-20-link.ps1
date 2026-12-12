$ErrorActionPreference='Stop'
Write-Host "=== h18-20-link on $env:COMPUTERNAME ==="
$cfg = 'CN=Configuration,DC=lab,DC=local'
$oidBase = "CN=OID,CN=Public Key Services,CN=Services,$cfg"
$oid = '1.3.6.1.4.1.311.21.8.1934178.7574290.2703770.4099705.8100017.194.1.200'
$last = $oid.Split('.')[-1]
$groupDn = 'CN=ESC13-Admins,OU=Groups,DC=lab,DC=local'

# reuse an existing OID object for this OID if one exists
$found = $null
Get-ADObject -SearchBase $oidBase -Filter 'objectClass -eq "msPKI-Enterprise-Oid"' -Properties 'msPKI-Cert-Template-OID' |
  ForEach-Object { if ($_.'msPKI-Cert-Template-OID' -eq $oid) { $found = $_.DistinguishedName } }
if (-not $found) {
  $suffix = [guid]::NewGuid().ToString('N').ToUpper()
  $container = [ADSI]"LDAP://10.0.0.10/$oidBase"; $container.GetInfo()
  $o = $container.Create('msPKI-Enterprise-Oid', "CN=$last.$suffix")
  $o.Properties['displayName'].Value = "H18-UserPolicy"
  $o.Properties['msPKI-Cert-Template-OID'].Value = $oid
  $o.Properties['flags'].Value = 1
  $o.SetInfo()
  $found = "CN=$last.$suffix,$oidBase"
  Write-Host "CREATED $found"
} else { Write-Host "EXISTS $found" }

$t = [ADSI]"LDAP://10.0.0.10/$found"; $t.GetInfo()
Write-Host ("before link='{0}'" -f $t.Properties['msDS-OIDToGroupLink'].Value)
$t.Properties['msDS-OIDToGroupLink'].Value = $groupDn
$t.SetInfo()
$t2 = [ADSI]"LDAP://10.0.0.10/$found"; $t2.GetInfo()
Write-Host ("after link='{0}'" -f $t2.Properties['msDS-OIDToGroupLink'].Value)
$g = Get-ADGroup -Identity 'ESC13-Admins' -Properties member
Write-Host ("group members={0}" -f ($g.member -join ','))
Write-Host 'RESULT: H18_LINK_OK'

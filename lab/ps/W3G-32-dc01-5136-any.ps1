$ErrorActionPreference='Continue'
Write-Host '--- auditpol Directory Service Changes ---'
& auditpol.exe /get /subcategory:"Directory Service Changes" 2>&1 | Select-Object -Last 2
Write-Host '--- SACL on CN=Bob ---'
& dsacls.exe 'CN=Bob,CN=Users,DC=lab,DC=local' 2>&1 | Select-String -Pattern 'Audit|Everyone|SACL' | ForEach-Object { $_.Line.Trim() }
Write-Host '--- any 5136 in the last 40 min (top 12) ---'
$since=(Get-Date).AddMinutes(-40)
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5136; StartTime=$since} -ErrorAction SilentlyContinue |
  Select-Object -First 12 | ForEach-Object {
    $x=[xml]$_.ToXml(); $d=@{}
    foreach ($node in $x.Event.EventData.Data) { $d[$node.Name]=$node.'#text' }
    "[{0}] rec={1} {2}\{3} {4} attr={5} op={6}" -f $_.TimeCreated,$_.RecordId,$d['SubjectDomainName'],$d['SubjectUserName'],$d['ObjectDN'],$d['AttributeLDAPDisplayName'],$d['OperationType']
  }
Write-Host '--- current msDS-KeyCredentialLink on bob (as admin) ---'
Import-Module ActiveDirectory
(Get-ADUser bob -Properties 'msDS-KeyCredentialLink').'msDS-KeyCredentialLink' | ForEach-Object { "  $_" }
Write-Host '~5136_ANY_DONE'

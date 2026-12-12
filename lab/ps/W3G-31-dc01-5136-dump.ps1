<#
W3G-31-dc01-5136-dump.ps1
Dump 5136 records for msDS-KeyCredentialLink in the last N minutes, with the
full attribute value rendering (Q37).
  -Minutes 20 [-ObjectDN CN=Bob...]
#>
param([int]$Minutes = 20, [string]$Attribute = 'msDS-KeyCredentialLink', [string]$ObjectLike = '*')
$ErrorActionPreference='Continue'
$since = (Get-Date).AddMinutes(-$Minutes)
Write-Host "5136 records with AttributeLDAPDisplayName=$Attribute since $($since.ToString('dd/MM/yyyy HH:mm:ss'))"
$ev = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5136; StartTime=$since} -ErrorAction SilentlyContinue
$n = 0
foreach ($e in $ev) {
    $x = [xml]$e.ToXml(); $d = @{}
    foreach ($node in $x.Event.EventData.Data) { $d[$node.Name] = $node.'#text' }
    if ($d['AttributeLDAPDisplayName'] -ne $Attribute) { continue }
    if ($ObjectLike -ne '*' -and $d['ObjectDN'] -notlike $ObjectLike) { continue }
    $n++
    Write-Host ''
    Write-Host ("record={0} time={1}" -f $e.RecordId, $e.TimeCreated)
    Write-Host ("  Subject: {0}\{1}  (SID {2})" -f $d['SubjectDomainName'], $d['SubjectUserName'], $d['SubjectUserSid'])
    Write-Host ("  ObjectDN: {0}" -f $d['ObjectDN'])
    Write-Host ("  Operation: {0}" -f $d['OperationType'])
    Write-Host ("  AttributeValue: {0}" -f $d['AttributeValue'])
    Write-Host ("  AttributeSyntaxOID: {0}" -f $d['AttributeSyntaxOid'])
}
Write-Host ''
Write-Host "matching records: $n"
Write-Host '~5136_DUMP_DONE'

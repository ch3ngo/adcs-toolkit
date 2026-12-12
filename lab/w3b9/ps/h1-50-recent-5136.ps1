# h1-50-recent-5136.ps1 - dump recent 5136 events for certificate templates.
#   -Minutes 15
param([int]$Minutes = 15)
$since = (Get-Date).AddMinutes(-$Minutes)
"=== 5136 since $($since.ToString('HH:mm:ss')) ==="
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5136; StartTime=$since} -ErrorAction SilentlyContinue |
  Sort-Object TimeCreated | ForEach-Object {
    $x = [xml]$_.ToXml(); $f = @{}
    $x.Event.EventData.Data | ForEach-Object { $f[$_.Name] = $_.'#text' }
    if ($f['ObjectClass'] -eq 'pKICertificateTemplate') {
      "RECORD=$($_.RecordId) [$($_.TimeCreated.ToString('HH:mm:ss'))] dn=$($f['ObjectDN']) attr=$($f['AttributeLDAPDisplayName']) value=$($f['AttributeValue']) op=$($f['OperationType']) by=$($f['SubjectAccount'])"
    }
  }
'~DONE'

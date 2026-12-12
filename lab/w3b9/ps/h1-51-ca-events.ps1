# h1-51-ca-events.ps1 - CA-side audit for an H1 issuance: 4886/4887 (request
# approved/denied) and 4898/4899/4900 (template load/update).
#   -Minutes 15
param([int]$Minutes = 15)
$since = (Get-Date).AddMinutes(-$Minutes)
"=== CA Security 4886/4887/4898/4899/4900 since $($since.ToString('HH:mm:ss')) ==="
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4886,4887,4898,4899,4900; StartTime=$since} -ErrorAction SilentlyContinue |
  Sort-Object TimeCreated | ForEach-Object {
    $x = [xml]$_.ToXml(); $f = @{}
    $x.Event.EventData.Data | ForEach-Object { $f[$_.Name] = $_.'#text' }
    $keys = ($f.Keys | Sort-Object) -join ','
    "[$($_.TimeCreated.ToString('HH:mm:ss'))] Id=$($_.Id) " + (($f.Keys | Sort-Object | ForEach-Object { "$_=$($f[$_])" }) -join ' | ')
  }
'~DONE'

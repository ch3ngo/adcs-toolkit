param([string]$Mac)
$ErrorActionPreference = 'Continue'
'=== 4900 events on CA01 ==='
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4900} -MaxEvents 6 -ErrorAction SilentlyContinue |
  ForEach-Object { '{0} rec={1}' -f $_.TimeCreated.ToString('dd/MM/yyyy HH:mm:ss'), $_.RecordId }
'=== 4899 events on CA01 ==='
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4899} -MaxEvents 6 -ErrorAction SilentlyContinue |
  ForEach-Object { '{0} rec={1}' -f $_.TimeCreated.ToString('dd/MM/yyyy HH:mm:ss'), $_.RecordId }
'=== 4886 last 3 ==='
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4886} -MaxEvents 3 -ErrorAction SilentlyContinue |
  ForEach-Object { '{0} rec={1}' -f $_.TimeCreated.ToString('dd/MM/yyyy HH:mm:ss'), $_.RecordId }
'RESULT: CA_EVENT_IDS'

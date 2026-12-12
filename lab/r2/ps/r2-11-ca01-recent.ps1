$ErrorActionPreference='Continue'
"NOW=" + (Get-Date -Format 'dd/MM/yyyy HH:mm:ss')
"== newest 25 Application events =="
Get-WinEvent -LogName Application -MaxEvents 25 -ErrorAction SilentlyContinue |
  Select-Object TimeCreated, Id, ProviderName | Format-Table -AutoSize | Out-String
"== all 4880..5061 any time, newest 15 =="
Get-WinEvent -LogName Application -ErrorAction SilentlyContinue |
  Where-Object { $_.Id -ge 4880 -and $_.Id -le 5061 } |
  Select-Object -First 15 TimeCreated, Id, ProviderName | Format-Table -AutoSize | Out-String

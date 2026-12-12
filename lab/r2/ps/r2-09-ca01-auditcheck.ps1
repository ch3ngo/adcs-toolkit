$ErrorActionPreference='Continue'
"== CertSvc audit registry =="
$c = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\LAB-CA01-CA' -ErrorAction SilentlyContinue
"EditFlags=0x{0:X}" -f [int]$c.EditFlags
"AuditFilter={0}" -f $c.AuditFilter
"== newest Application events from CertSvc source =="
Get-WinEvent -LogName Application -MaxEvents 200 -ErrorAction SilentlyContinue |
  Where-Object { $_.ProviderName -match 'Certification|CertSvc|Microsoft-Windows-CertificateServices' } |
  Select-Object -First 12 TimeCreated, Id, ProviderName, @{n='Msg';e={($_.Message -split "`n")[0]}} | Format-Table -AutoSize | Out-String
"== counts by id (all time up to 4000 events) =="
Get-WinEvent -LogName Application -MaxEvents 4000 -ErrorAction SilentlyContinue |
  Where-Object { $_.Id -in 4876,4877,4886,4887,4888,4898,4899,4900,5058,5059,5061 } |
  Group-Object Id | Select-Object Name,Count | Format-Table -AutoSize | Out-String

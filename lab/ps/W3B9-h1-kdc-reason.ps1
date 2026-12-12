# W3B9-h1-kdc-reason.ps1 v2
$ErrorActionPreference = 'Continue'
"=== registry NTAuth subkeys ==="
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\NTAuth\Certificates' | ForEach-Object { $_.PSChildName }
"=== System log: Kerberos KDC events, last 300 records ==="
Get-WinEvent -LogName System -MaxEvents 400 -ErrorAction SilentlyContinue |
  Where-Object { $_.ProviderName -match 'Kerberos' -and $_.Id -in 21,39,40,41,42,17,16 } |
  Select-Object -First 6 | ForEach-Object {
    '--- Id=' + $_.Id + ' ' + $_.TimeCreated + ' provider=' + $_.ProviderName + ' ---'
    $_.Message
  }

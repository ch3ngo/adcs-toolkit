# W3B9-h2-checks.ps1 - H2: is request 27 persisted, revocable, audited?
$ErrorActionPreference = 'Continue'
$serial = '680000001B6647196A3B651B9C00000000001B'
"=== 1. certutil -view RequestID=27 ==="
certutil -view -restrict "RequestID=27" -out "RequestID,Disposition,SerialNumber" 2>&1 | Select-Object -Last 8
"=== 2. certutil -view RequestID=27 (plain) ==="
(certutil -view -restrict "RequestID=27" 2>&1 | Select-String -Pattern 'Row|Rows|No entries|0x80070490|not found').Line
"=== 3. certutil -view by serial ==="
certutil -view -restrict "SerialNumber=$serial" -out "RequestID,SerialNumber,Disposition" 2>&1 | Select-Object -Last 6
"=== 4. total row count ==="
(certutil -view -restrict "RequestID>=0" -out "RequestID" 2>&1 | Select-String -Pattern '^  Issued Request ID').Count
"=== 5. revoke attempt ==="
certutil -revoke $serial 1 2>&1
"=== 6. revoke attempt with a wrong serial (control) ==="
certutil -revoke 68000000DEADBEEF00000000000000000000AA 1 2>&1
"=== 7. CA events 4886/4887 for this window ==="
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4886,4887,4888} -MaxEvents 12 -ErrorAction SilentlyContinue |
  Where-Object { $_.TimeCreated -gt (Get-Date).AddMinutes(-25) } |
  ForEach-Object { '--- ' + $_.Id + ' ' + $_.TimeCreated + ' ---'; $_.Message }

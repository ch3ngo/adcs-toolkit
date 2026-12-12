# W3B9-h2-rows.ps1 - H2: rows 26-30 and total count (v1 template with 0x1000)
$ErrorActionPreference = 'Continue'
foreach ($id in 26..30) {
  $out = certutil -view -restrict "RequestID=$id" -out "RequestID,Disposition,SerialNumber,CommonName" 2>&1
  "--- RequestID=$id ---"
  ($out | Select-String -Pattern 'Rows|Issued Request ID|Request Disposition|Serial Number|Issued Common Name|FAILED').Line
}
"=== total rows ==="
(certutil -view -restrict "RequestID>=0" -out "RequestID" 2>&1 | Select-String -Pattern '^  Issued Request ID').Count
"=== re-backup ==="
Remove-Item -Recurse -Force C:\lab\certlog-backup -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force C:\lab\certlog-backup | Out-Null
certutil -backupDB C:\lab\certlog-backup 2>&1 | Select-Object -Last 2
Get-ChildItem -Recurse C:\lab\certlog-backup | Select-Object FullName,Length
Get-FileHash 'C:\lab\certlog-backup\DataBase\LAB-CA01-CA.edb' -Algorithm SHA256 | Select-Object Hash

# W3B9-h1-ca-read.ps1 - H1 CA-side record reads (block 9, v2)
$ErrorActionPreference = 'Continue'
"=== variant A: plain -restrict ==="
certutil -view -restrict "RequestID=29" 2>&1 | Select-Object -First 20
"=== variant B: -out RequestID,NotBefore,NotAfter,CommonName ==="
certutil -view -restrict "RequestID=29" -out "RequestID,NotBefore,NotAfter,CommonName" 2>&1 | Select-Object -First 15
"=== variant C: -out RequestID,SerialNumber,Disposition ==="
certutil -view -restrict "RequestID=29" -out "RequestID,SerialNumber,Disposition" 2>&1 | Select-Object -First 15
"=== variant D: all rows count ==="
(certutil -view -restrict "RequestID>0" -out "RequestID" 2>&1 | Select-String -Pattern 'RequestID').Count

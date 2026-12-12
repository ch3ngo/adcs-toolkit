# W3B9-h2-row27.ps1 - full record for RequestID 27 (H2)
$ErrorActionPreference = 'Continue'
"=== row 27: identity fields ==="
certutil -view -restrict "RequestID=27" -out "RequestID,RequesterName,Disposition,SerialNumber,NotBefore,NotAfter,CommonName,RequestFlags" 2>&1 | Select-Object -Last 22
"=== row 27: certificate blob size via raw view ==="
certutil -view -restrict "RequestID=27" -out "RequestID,RawCertificate" 2>&1 | Select-String -Pattern 'RequestID|RawCertificate|Binary|Size|Rows' | Select-Object -First 10
"=== revoked rows ==="
certutil -view -restrict "RequestID=27" -out "RequestID,RevokedWhen,RevokedReason,Disposition" 2>&1 | Select-Object -Last 12

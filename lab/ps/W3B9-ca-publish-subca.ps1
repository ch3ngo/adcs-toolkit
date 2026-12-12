# W3B9-ca-publish-subca.ps1 - publish SubCA for the H1 positive control
# Run as LAB\Administrator on CA01 (91-start-as-domain).
"=== before ==="
certutil -CATemplates 2>&1 | Select-String -Pattern 'SubCA'
"=== publish SubCA ==="
certutil -SetCATemplates +SubCA 2>&1
"=== Restart CertSvc ==="
Restart-Service CertSvc -Force
Start-Sleep -Seconds 12
certutil -ping 2>&1 | Select-Object -First 5
"=== after ==="
certutil -CATemplates 2>&1 | Select-String -Pattern 'SubCA|H1-Flags80'

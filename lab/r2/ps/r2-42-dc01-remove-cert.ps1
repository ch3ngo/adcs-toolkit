$ErrorActionPreference='Continue'
"== LocalMachine\\My before =="
Get-ChildItem Cert:\LocalMachine\My | Select-Object Subject,Thumbprint,NotAfter | Format-Table -AutoSize | Out-String
$tp='A154215E3A5150C79E87F3851E1775D5E75A402A'
if (Test-Path "Cert:\LocalMachine\My\$tp") { Remove-Item "Cert:\LocalMachine\My\$tp" -Force; "removed=$tp" } else { "not found=$tp" }
Restart-Service kdc -Force
Start-Sleep -Seconds 5
"== LocalMachine\\My after =="
Get-ChildItem Cert:\LocalMachine\My | Select-Object Subject,Thumbprint | Format-Table -AutoSize | Out-String
"kdc=$((Get-Service kdc).Status)"
"RESULT: R2_REMOVE_CERT_OK"

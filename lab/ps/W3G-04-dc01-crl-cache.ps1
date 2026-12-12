$ErrorActionPreference='Continue'
$c = Get-ChildItem Cert:\LocalMachine\My | Select-Object -First 1
Write-Host "cert=$($c.Thumbprint) notBefore=$($c.NotBefore) notAfter=$($c.NotAfter)"
Write-Host '--- extensions ---'
$c.Extensions | ForEach-Object { "$($_.Oid.FriendlyName) / $($_.Oid.Value): $($_.Format($false))" }
Write-Host '--- urlcache (before) ---'
& certutil -urlcache '*' 2>&1 | Select-String -Pattern 'CRL|ESC-CA01|ldap:///' | Select-Object -First 10
Write-Host '--- deleting url cache ---'
& certutil -urlcache '*' delete 2>&1 | Select-Object -Last 3
Write-Host '--- restarting kdc ---'
Restart-Service kdc -Force
Start-Sleep -Seconds 5
Write-Host "kdc=$((Get-Service kdc).Status)"
Write-Host '~CRL_CACHE_DONE'

$ErrorActionPreference='Continue'
if ($env:COMPUTERNAME -eq 'CA01') {
  Write-Host '--- publish CRL ---'
  & certutil -CRL 2>&1 | Select-Object -Last 5
  & certutil -ping 2>&1 | Select-Object -Last 2
} elseif ($env:COMPUTERNAME -eq 'DC01') {
  Write-Host '--- urlcache before ---'
  & certutil -urlcache '*' 2>&1 | Select-String -Pattern 'CRL|ESC-CA01|ldap:///' | Select-Object -First 6
  & certutil -urlcache '*' delete 2>&1 | Select-Object -Last 2
  Restart-Service kdc -Force
  Start-Sleep -Seconds 5
  Write-Host "kdc=$((Get-Service kdc).Status)"
}
Write-Host '~CRL_REFRESH_DONE'

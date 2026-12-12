<#
89-restart-kdc.ps1
Restarts the KDC service on DC01 so it reloads the NTAuth store.

Why: after certutil -dspublish puts the CA into CN=NTAuthCertificates, a running
KDC keeps its cached view and PKINIT keeps failing with
KDC_ERROR_CLIENT_NOT_TRUSTED. A service restart is what makes it take effect.

Run on DC01.
#>

$ErrorActionPreference = 'Stop'
Write-Host "=== 89-restart-kdc on $env:COMPUTERNAME ==="
Write-Host "KDC before: $((Get-Service kdc).Status)"
Restart-Service kdc -Force
Start-Sleep -Seconds 5
Write-Host "KDC after : $((Get-Service kdc).Status)"
& certutil -pulse | Out-Null
Write-Host "RESULT: KDC_RESTARTED"

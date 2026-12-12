<#
w3b12-35-ca01-restart-certsrv.ps1
Item 39 (a): restart the CA service, then dump 5058/5061 immediately. This is
the "service loading its own key" case the rule has to tell apart from a backup.
#>
$ErrorActionPreference = 'Continue'
Write-Host ("== restart CertSvc : {0} ==" -f (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
Stop-Service CertSvc -Force
Start-Sleep -Seconds 5
Start-Service CertSvc
Start-Sleep -Seconds 8
Get-Service CertSvc | Select-Object Status | Format-List | Out-String | Write-Host

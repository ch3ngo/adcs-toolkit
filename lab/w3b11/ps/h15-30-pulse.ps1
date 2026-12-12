param([string]$Phase='baseline')
$ErrorActionPreference='Continue'
Write-Host "=== h15-30-pulse on $env:COMPUTERNAME phase=$Phase $(Get-Date -Format o) ==="
Write-Host '--- certutil -pulse ---'
& certutil -pulse 2>&1 | Select-Object -Last 8
Start-Sleep -Seconds 15
Write-Host '--- CertificateServicesClient lifecycle (System) last 12 ---'
Get-WinEvent -LogName 'Microsoft-Windows-CertificateServicesClient-Lifecycle-System/Operational' -MaxEvents 12 -ErrorAction SilentlyContinue |
  ForEach-Object { "{0} id={1} {2}" -f $_.TimeCreated,$_.Id,($_.Message -replace "`r?`n",' ') }
Write-Host '--- CertificateServicesClient lifecycle (User) last 6 ---'
Get-WinEvent -LogName 'Microsoft-Windows-CertificateServicesClient-Lifecycle-User/Operational' -MaxEvents 6 -ErrorAction SilentlyContinue |
  ForEach-Object { "{0} id={1} {2}" -f $_.TimeCreated,$_.Id,($_.Message -replace "`r?`n",' ') }
Write-Host '--- CAPI2 operational last 8 (policy fetch) ---'
Get-WinEvent -LogName 'Microsoft-Windows-CAPI2/Operational' -MaxEvents 8 -ErrorAction SilentlyContinue |
  ForEach-Object { "{0} id={1} {2}" -f $_.TimeCreated,$_.Id,($_.Message -replace "`r?`n",' ') }
Write-Host "RESULT: H15_PULSE_OK $Phase"

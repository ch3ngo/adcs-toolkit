$ErrorActionPreference='Continue'
$boot=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime
Write-Host "boot=$boot"
Write-Host '--- System log level 1-3 since boot (top 25) ---'
Get-WinEvent -FilterHashtable @{LogName='System'; Level=1,2,3; StartTime=$boot} -ErrorAction SilentlyContinue |
  Select-Object -First 25 | ForEach-Object { "[{0}] src={1} id={2} :: {3}" -f $_.TimeCreated, $_.ProviderName, $_.Id, (($_.Message -replace "`r?`n",' ').Substring(0,[Math]::Min(220,($_.Message -replace "`r?`n",' ').Length))) }
Write-Host '--- KDC operational channel ---'
try {
  Get-WinEvent -LogName 'Microsoft-Windows-Kerberos-Key-Distribution-Center/Operational' -MaxEvents 15 -ErrorAction Stop |
    ForEach-Object { "[{0}] id={1} :: {2}" -f $_.TimeCreated, $_.Id, (($_.Message -replace "`r?`n",' ').Substring(0,[Math]::Min(200,($_.Message -replace "`r?`n",' ').Length))) }
} catch { Write-Host "channel read: $($_.Exception.Message)" }
Write-Host '~KDC_EVENTS_DONE'

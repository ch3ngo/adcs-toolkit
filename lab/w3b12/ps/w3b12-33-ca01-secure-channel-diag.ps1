<#
w3b12-33-ca01-secure-channel-diag.ps1
Diagnose the remaining 1311 on CA01: Netlogon state, recent Netlogon errors,
time skew, and the trust test.
#>
$ErrorActionPreference = 'Continue'
Write-Host ("host={0} time={1} (UTC bias {2} min)" -f $env:COMPUTERNAME, (Get-Date), [int]([TimeZone]::CurrentTimeZone.GetUtcOffset((Get-Date)).TotalMinutes))

Write-Host "== services =="
Get-Service Netlogon, kdc, lanmanworkstation, DNS -ErrorAction SilentlyContinue |
    Select-Object Name, Status, StartMode | Format-Table -AutoSize | Out-String | Write-Host

Write-Host "== w32time / skew =="
& w32tm.exe /stripchart /computer:dc01.lab.local /samples:2 /dataonly 2>&1 | Out-String | Write-Host

Write-Host "== Test-ComputerSecureChannel =="
try { Test-ComputerSecureChannel -Server DC01.lab.local -ErrorAction Stop } catch { Write-Host ("test threw: " + $_.Exception.Message) }

Write-Host "== machine account in AD (via LDAP) =="
try {
    $entry = New-Object System.DirectoryServices.DirectoryEntry("LDAP://CN=CA01,CN=Computers,DC=lab,DC=local")
    Write-Host ("DN ok, name=" + $entry.Properties['name'].Value)
    Write-Host ("pwdLastSet=" + $entry.Properties['pwdLastSet'].Value)
} catch { Write-Host ("LDAP bind/read failed: " + $_.Exception.Message) }

Write-Host "== System log, Netlogon/Kerberos errors, last 30 min =="
$ev = Get-WinEvent -FilterHashtable @{ LogName='System'; StartTime=(Get-Date).AddMinutes(-30) } -ErrorAction SilentlyContinue |
      Where-Object { $_.ProviderName -match 'Netlogon|Kerberos|LsaSrv' -and $_.LevelDisplayName -in @('Error','Warning') } |
      Select-Object -First 12
foreach ($e in $ev) {
    Write-Host ("--- {0} id={1} {2}" -f $e.TimeCreated.ToString('HH:mm:ss'), $e.Id, $e.ProviderName)
    Write-Host ("    " + (($e.Message -replace "`r?`n", ' ').Substring(0, [Math]::Min(220, ($e.Message -replace "`r?`n", ' ').Length))))
}
Write-Host "RESULT: R1_CHANNELDIAG_DONE"

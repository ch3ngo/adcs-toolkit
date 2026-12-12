<#
w3b12-34-dc01-health-ca01account.ps1
DC-side view: is NTDS healthy, and what does the 707 branch hold for CA01's
machine account (password age, enabled state, DNS hostname)?
#>
$ErrorActionPreference = 'Continue'
Write-Host ("host={0} time={1}" -f $env:COMPUTERNAME, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
Write-Host "== services =="
Get-Service NTDS, Netlogon, kdc, DNS | Select-Object Name, Status | Format-Table -AutoSize | Out-String | Write-Host

Write-Host "== CA01 machine account =="
try {
    $c = Get-ADComputer CA01 -Properties PasswordLastSet, Enabled, DNSHostName, LastLogonDate, servicePrincipalName -ErrorAction Stop
    $c | Select-Object Name, Enabled, DNSHostName, PasswordLastSet, LastLogonDate | Format-List | Out-String | Write-Host
    Write-Host ("SPNs: " + ($c.servicePrincipalName -join '; '))
} catch { Write-Host ("Get-ADComputer failed: " + $_.Exception.Message) }

Write-Host "== DC01 machine account =="
Get-ADComputer DC01 -Properties PasswordLastSet | Select-Object Name, PasswordLastSet | Format-List | Out-String | Write-Host

Write-Host "== dcdiag advertising + services =="
& dcdiag.exe /test:advertising /test:services /test:netlogons 2>&1 |
    Select-String -Pattern 'passed|failed|error|warning' | Select-Object -First 15 | Out-String | Write-Host

Write-Host "== recent 4771/4776/5807 on DC =="
$ev = Get-WinEvent -FilterHashtable @{ LogName='System'; StartTime=(Get-Date).AddMinutes(-40) } -ErrorAction SilentlyContinue |
      Where-Object { $_.Id -in @(5807,5723,3210,5719) } | Select-Object -First 6
foreach ($e in $ev) { Write-Host ("{0} id={1} {2}" -f $e.TimeCreated.ToString('HH:mm:ss'), $e.Id, (($e.Message -replace "`r?`n",' ').Substring(0,[Math]::Min(160,($e.Message -replace "`r?`n",' ').Length)))) }
Write-Host "RESULT: R1_DCHEALTH_DONE"

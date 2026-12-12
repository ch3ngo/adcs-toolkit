<#
w3b12-32-ca01-rejoin.ps1
CA01 (03/12 snapshot) vs DC01 rolled back to the 02/12 707 branch: the machine
account secret is newer on CA01, so the secure channel fails with 1311
(ERROR_NO_LOGON_SERVERS) and every AD-backed CA read returns access denied.
Reset the machine password, then re-check.
#>
$ErrorActionPreference = 'Continue'
$cred = New-Object System.Management.Automation.PSCredential(
    'LAB\Administrator',
    (ConvertTo-SecureString 'P@ssw0rd' -AsPlainText -Force))

Write-Host "== before =="
& nltest.exe /sc_query:lab.local 2>&1 | Out-String | Write-Host

Write-Host "== reset machine password =="
try {
    Reset-ComputerMachinePassword -Server DC01.lab.local -Credential $cred -ErrorAction Stop
    Write-Host 'Reset-ComputerMachinePassword OK'
} catch {
    Write-Host ("reset FAILED: " + $_.Exception.Message)
}

Start-Sleep -Seconds 3
Write-Host "== after =="
& nltest.exe /sc_query:lab.local 2>&1 | Out-String | Write-Host

Write-Host "== CA template read =="
& certutil.exe -CATemplates 2>&1 | Select-String -Pattern 'ESC1-SAN|ESC3-Agent|User --|Access is denied' | Select-Object -First 6 | Out-String | Write-Host
Write-Host "RESULT: R1_REJOIN_DONE"

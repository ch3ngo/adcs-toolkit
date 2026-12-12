<#
w3b12-31-ca01-domain-health.ps1
Check CA01's secure channel to the domain and an LDAP read, after the DC was
rolled back to the 707 branch (machine account secret may be newer on CA01).
#>
$ErrorActionPreference = 'Continue'
Write-Host ("host={0} time={1}" -f $env:COMPUTERNAME, (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'))
Write-Host "== secure channel =="
& nltest.exe /sc_query:lab.local 2>&1 | Out-String | Write-Host
Write-Host "== DC discovery =="
& nltest.exe /dsgetdc:lab.local 2>&1 | Out-String | Write-Host
Write-Host "== LDAP read as the machine account =="
try {
    $r = Get-ADRootDSE -Server dc01.lab.local -ErrorAction Stop
    Write-Host ("rootDSE ok: {0}" -f $r.dnsHostName)
} catch {
    Write-Host ("rootDSE FAILED: " + $_.Exception.Message)
}
Write-Host "== CA service =="
Get-Service CertSvc | Select-Object Status | Format-List | Out-String | Write-Host
Write-Host "RESULT: R1_CAHEALTH_DONE"

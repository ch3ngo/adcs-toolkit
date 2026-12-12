<#
w3b12-11-dc01-audit-check.ps1
Diagnostic for item 38: is Directory Service Changes auditing on, and did any
5136 land at all in the last 15 minutes?
#>
$ErrorActionPreference = 'Continue'

Write-Host "== auditpol DS Access =="
auditpol /get /category:"DS Access" 2>&1 | Out-String | Write-Host
Write-Host "== auditpol subcategory GUID =="
auditpol /get /subcategory:"{0CCE923F-69AE-11D9-BED3-505054503030}" 2>&1 | Out-String | Write-Host
Write-Host "== policy registry =="
$p = 'HKLM:\SECURITY\Policy\PolAdtEv'
(Get-ItemProperty $p -ErrorAction SilentlyContinue) | Format-List | Out-String | Write-Host

Write-Host "== last 5136 records (15 min, any object) =="
$ev = Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=5136; StartTime=(Get-Date).AddMinutes(-15) } -ErrorAction SilentlyContinue
if ($ev) {
    Write-Host ("count={0}" -f $ev.Count)
    $ev | Select-Object -First 5 TimeCreated, RecordId |
        Format-Table -AutoSize | Out-String | Write-Host
    Write-Host "== first message =="
    $ev[0].Message
} else {
    Write-Host "no 5136 in the last 15 minutes"
}

Write-Host "== SACL on the test object =="
$dn = 'CN=R1-OpTest,CN=Users,DC=lab,DC=local'
if (Get-ADUser -Filter "sAMAccountName -eq 'r1optest'" -ErrorAction SilentlyContinue) {
    $acl = Get-Acl -Path "AD:\$dn" -Audit
    $acl.GetAuditRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
        ForEach-Object { Write-Host ("  {0} | {1} | {2}" -f $_.IdentityReference, $_.ActiveDirectoryRights, $_.AuditFlags) }
    Write-Host ("sddl: " + $acl.Sddl)
} else { Write-Host "test object gone" }

Write-Host "RESULT: R1_AUDITCHECK_DONE"

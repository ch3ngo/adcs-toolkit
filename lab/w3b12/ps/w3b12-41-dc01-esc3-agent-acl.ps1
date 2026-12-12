<#
w3b12-41-dc01-esc3-agent-acl.ps1
Why did RequestId 33 (ESC3-Agent, alice) get denied? Dump the template's Enroll
/ Autoenroll ACEs and its flags.
#>
$ErrorActionPreference = 'Continue'
$dn = 'CN=ESC3-Agent,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local'
$acl = Get-Acl -Path "AD:\$dn"
Write-Host "== ESC3-Agent ACL =="
$acl.Access | ForEach-Object {
    Write-Host ("{0,-40} {1,-28} {2}" -f $_.IdentityReference, $_.ActiveDirectoryRights, $_.ObjectType)
}
Write-Host "== flags / EKU =="
$t = Get-ADObject -Identity $dn -Properties flags, 'msPKI-Certificate-Application-Policy', 'msPKI-Enrollment-Flag', 'msPKI-RA-Signature'
$t | Select-Object flags, msPKI-Enrollment-Flag, msPKI-RA-Signature | Format-List | Out-String | Write-Host
Write-Host ("app policies: " + ($t.'msPKI-Certificate-Application-Policy' -join ', '))
Write-Host ("class: " + $t.ObjectClass)
Write-Host "== who is alice / bob =="
Get-ADUser -Filter { sAMAccountName -eq 'alice' -or sAMAccountName -eq 'bob' } | Select-Object SamAccountName, objectSid | Format-Table -AutoSize | Out-String | Write-Host
Write-Host "RESULT: R1_ESC3ACL_DONE"

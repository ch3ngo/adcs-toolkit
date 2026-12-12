<#
w3b12-44-dc01-alice-mail.ps1
Item 9: the ESC3-Agent request fails with 0x80094812
(CERTSRV_E_SUBJECT_EMAIL_REQUIRED) on the esc-full baseline because alice has
no mail attribute and the template requires a subject email. Set it (lab-only,
discarded by the esc-full restore) so the on-behalf-of pair can be captured.
#>
$ErrorActionPreference = 'Continue'
Import-Module ActiveDirectory -ErrorAction SilentlyContinue
$u = Get-ADUser alice -Properties mail
Write-Host ("mail before = '{0}'" -f $u.mail)
if (-not $u.mail) {
    Set-ADUser alice -EmailAddress 'alice@lab.local'
    Write-Host 'mail set to alice@lab.local'
}
$u2 = Get-ADUser alice -Properties mail
Write-Host ("mail after  = '{0}'" -f $u2.mail)
Write-Host "RESULT: R1_ALICEMAIL_DONE"

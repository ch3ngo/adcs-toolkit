<#
W3G-50-persist1-password-reset.ps1
PERSIST1: a certificate issued before a password reset still authenticates.
Run as Administrator on DC01: reset alice's password, print the timestamps.
  -Restore puts the documented lab password back.
#>
param([switch]$Restore)
$ErrorActionPreference='Stop'
Import-Module ActiveDirectory
$new = ConvertTo-SecureString 'P@ssw0rd-reset' -AsPlainText -Force
$orig = ConvertTo-SecureString 'P@ssw0rd-alice' -AsPlainText -Force
if ($Restore) {
    Set-ADAccountPassword alice -Reset -NewPassword $orig
    Write-Host ("restored alice password at {0}" -f (Get-Date).ToString('dd/MM/yyyy HH:mm:ss'))
} else {
    Set-ADAccountPassword alice -Reset -NewPassword $new
    Write-Host ("reset alice password at {0}" -f (Get-Date).ToString('dd/MM/yyyy HH:mm:ss'))
}
$u = Get-ADUser alice -Properties pwdLastSet
Write-Host ("pwdLastSet={0}" -f [DateTime]::FromFileTime($u.pwdLastSet).ToString('dd/MM/yyyy HH:mm:ss'))
Write-Host 'RESULT: PERSIST1_PASSWORD_CHANGED'

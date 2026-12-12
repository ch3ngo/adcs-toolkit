<#
W3E-20-dc01-scbe.ps1
Sets StrongCertificateBindingEnforcement for the 707 matrix and restarts the KDC.
  -Value 0|1|2   write the value
  -Value -1      delete the value (build default)
Prints the value as found after the write and the KDC state.
#>
param([int]$Value = -2)

$ErrorActionPreference = 'Stop'
$key = 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc'
if ($Value -eq -1) {
    Remove-ItemProperty -Path $key -Name StrongCertificateBindingEnforcement -ErrorAction SilentlyContinue
    # reg.exe so the delete is flushed for the KDC start below
    reg.exe delete 'HKLM\SYSTEM\CurrentControlSet\Services\Kdc' /v StrongCertificateBindingEnforcement /f 2>&1 | Out-Null
    Write-Host 'StrongCertificateBindingEnforcement deleted'
} elseif ($Value -ge 0) {
    reg.exe add 'HKLM\SYSTEM\CurrentControlSet\Services\Kdc' /v StrongCertificateBindingEnforcement /t REG_DWORD /d $Value /f 2>&1 | Out-Null
    Write-Host "StrongCertificateBindingEnforcement set to $Value"
} else {
    Write-Host 'no value given'
}
Restart-Service kdc -Force
Start-Sleep -Seconds 4
$now = (Get-ItemProperty $key -Name StrongCertificateBindingEnforcement -ErrorAction SilentlyContinue).StrongCertificateBindingEnforcement
Write-Host ("scbe_now=" + $(if ($null -eq $now) { 'ABSENT' } else { $now }) + " kdc=" + (Get-Service kdc).Status)
Write-Host 'RESULT: W3E20_OK'

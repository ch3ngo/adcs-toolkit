<#
2C-24-disable-wu.ps1
Wave 2C install fallback cleanup: restore wuauserv to Disabled after a wusa
install that used 2C-23. The policy NoAutoUpdate=1 is left in place.

Run after the post-install reboot and verification.
#>

$ErrorActionPreference = 'Continue'
$svc = Get-Service wuauserv -ErrorAction SilentlyContinue
Write-Host ("before={0}/{1}" -f $svc.Status, $svc.StartType)
if ($svc.Status -eq 'Running') { Stop-Service wuauserv -Force -ErrorAction SilentlyContinue }
Set-Service wuauserv -StartupType Disabled
$svc = Get-Service wuauserv
Write-Host ("after={0}/{1}" -f $svc.Status, $svc.StartType)
Write-Host 'WU_DISABLED_AGAIN'

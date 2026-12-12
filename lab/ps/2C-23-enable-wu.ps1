<#
2C-23-enable-wu.ps1
Wave 2C install fallback: the lab policy disables wuauserv, and wusa.exe then
fails with 0x422 (1058, service disabled). DISM is the first alternative but it
hung at 5 percent on CA01. This script temporarily sets wuauserv to Manual and
starts it so wusa can run, without changing the Windows Update policy
(NoAutoUpdate stays 1) and without internet access (NAT is unplugged/disabled).

Run before 2C-10 (wusa). Restore with 2C-24 after the reboot.
#>

$ErrorActionPreference = 'Stop'
$svc = Get-Service wuauserv
Write-Host ("before={0}/{1}" -f $svc.Status, $svc.StartType)
Set-Service wuauserv -StartupType Manual
if ($svc.Status -ne 'Running') { Start-Service wuauserv }
Start-Sleep -Seconds 2
$svc = Get-Service wuauserv
Write-Host ("after={0}/{1}" -f $svc.Status, $svc.StartType)
$au = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue
Write-Host ("NoAutoUpdate={0}" -f $au.NoAutoUpdate)
Write-Host 'WU_ENABLED_FOR_INSTALL'

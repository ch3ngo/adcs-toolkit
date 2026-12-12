<#
02-dc01-promote.ps1
Installs AD DS + DNS and promotes the first forest/domain controller for lab.local.
Ends by rebooting into the new role (the guestcontrol call will drop, that is expected).

Design notes:
 - Windows Server 2016 forest/domain functional level (WinThreshold) so the lab
   matches real-world 2016+ estates without needing newer-only features.
 - DSRM password equals the Administrator password, lab only, documented.
 - DNS is installed with the forest; no forwarders, the lab has no need to
   resolve the internet from the DC.
#>

$ErrorActionPreference = 'Stop'
$LogDir = 'C:\lab\logs'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
Start-Transcript -Path "$LogDir\02-dc01-promote.log" -Append | Out-Null

$DomainName  = 'lab.local'
$NetbiosName = 'LAB'
$DsrmPass    = 'P@ssw0rd'

Write-Host "=== 02-dc01-promote start ==="
Write-Host "--- installing AD-Domain-Services and DNS ---"
$r = Install-WindowsFeature -Name AD-Domain-Services, DNS -IncludeManagementTools
Write-Host "Install-WindowsFeature Success=$($r.Success) RestartNeeded=$($r.RestartNeeded)"

Import-Module ADDSDeployment -ErrorAction Stop

$sec = ConvertTo-SecureString $DsrmPass -AsPlainText -Force
Write-Host "--- promoting forest $DomainName ---"
Install-ADDSForest `
    -DomainName $DomainName `
    -DomainNetbiosName $NetbiosName `
    -ForestMode WinThreshold `
    -DomainMode WinThreshold `
    -InstallDns:$true `
    -SafeModeAdministratorPassword $sec `
    -DatabasePath 'C:\Windows\NTDS' `
    -LogPath 'C:\Windows\NTDS' `
    -SysvolPath 'C:\Windows\SYSVOL' `
    -NoRebootOnCompletion:$false `
    -Force

# Only reached if the reboot did not happen: Install-ADDSForest can return
# without rebooting when it is driven from a non-interactive session.
$reboot = ($env:COMPUTERNAME -ne 'DC01') -or $true
Write-Host "RESULT: PROMOTE_RETURNED, forcing reboot"
Stop-Transcript | Out-Null
Restart-Computer -Force

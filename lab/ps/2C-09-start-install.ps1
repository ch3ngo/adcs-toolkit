<#
2C-09-start-install.ps1
Wave 2C: register and start the CU install as a SYSTEM scheduled task, then
return immediately. The install script (2C-10) does the long work and reboots;
the caller polls its log with short guestcontrol reads, so no guestcontrol
session is held across the install.

Run on the target guest.
#>

param(
    [Parameter(Mandatory = $true)][string]$Msu,
    [Parameter(Mandatory = $true)][string]$Kb,
    [int]$ExpectedUbr = 0,
    [ValidateSet('wusa', 'dism')][string]$Method = 'wusa',
    [string]$Tag = 'branch'
)

$ErrorActionPreference = 'Stop'
$taskName = '2CInstall'
# Remove the previous run's log so the caller cannot read a stale result
# before the new task starts and truncates it.
Remove-Item "C:\lab\logs\2C-install-$Kb.log" -Force -ErrorAction SilentlyContinue
$arg = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\lab\2C-10-install-cu.ps1 -Msu `"$Msu`" -Kb $Kb -ExpectedUbr $ExpectedUbr -Method $Method -Tag $Tag"
$action = New-ScheduledTaskAction -Execute 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Argument $arg
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit (New-TimeSpan -Hours 3) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $taskName -Action $action -User 'SYSTEM' -RunLevel Highest `
    -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $taskName
Write-Host "2C_TASK_STARTED name=$taskName kb=$Kb msu=$Msu tag=$Tag"

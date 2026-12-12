<#
2C-40-start-online-cu.ps1
Wave 2C-tuned: register and start 2C-39 (SSU pass then LCU pass) as a SYSTEM
scheduled task and return immediately.

The tuned procedure makes no guestcontrol calls while servicing runs. The host
side waits on the reboot marker in VBox.log, then polls the UBR at most once
every five minutes.

Parameters:
  -Kb    KB number, e.g. KB5013944
  -Msu   .msu file name in C:\lab\updates
  -Tag   branch tag
#>

param(
    [Parameter(Mandatory = $true)][string]$Kb,
    [Parameter(Mandatory = $true)][string]$Msu,
    [string]$Tag = 'branch'
)

$ErrorActionPreference = 'Stop'
$taskName = "2COnlineCU-$Tag"
foreach ($f in @("C:\lab\logs\2C-online-cu.log", "C:\lab\logs\2C-svc-$Kb-ssu.log", "C:\lab\logs\2C-svc-$Kb-lcu.log")) {
    Remove-Item $f -Force -ErrorAction SilentlyContinue
}
$stateDir = 'C:\lab\state'
New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
Remove-Item "$stateDir\2C-started-$Tag.txt" -Force -ErrorAction SilentlyContinue
$arg = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\lab\2C-39-online-cu.ps1 -Kb $Kb -Msu `"$Msu`" -Tag $Tag"
$action = New-ScheduledTaskAction -Execute 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Argument $arg
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit (New-TimeSpan -Hours 3) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $taskName -Action $action -User 'SYSTEM' -RunLevel Highest `
    -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $taskName
"started task=$taskName kb=$Kb msu=$Msu tag=$Tag at $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')" |
    Set-Content -Path "$stateDir\2C-started-$Tag.txt" -Encoding ASCII
Write-Host "2C_ONLINE_TASK_STARTED name=$taskName kb=$Kb msu=$Msu tag=$Tag"

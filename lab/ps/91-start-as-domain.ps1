<#
91-start-as-domain.ps1
Registers and STARTS a scheduled task that runs a script as LAB\Administrator,
then returns immediately. Deliberately does not wait: VBoxManage guestcontrol
sessions get stuck when a guest process runs for many minutes, which then blocks
every later guestcontrol call. The caller polls the task output file with short
reads instead.

Usage:
  powershell -File C:\lab\91-start-as-domain.ps1 -Script C:\lab\05-ca01-adcs.ps1
#>

param(
    [Parameter(Mandatory = $true)][string]$Script,
    [string]$TaskName = 'LabRunAsDomain',
    [string]$User = 'LAB\Administrator',
    [string]$Password = 'P@ssw0rd',
    [string]$OutFile = 'C:\lab\logs\task.out',
    [int]$TimeoutMinutes = 90
)

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path 'C:\lab\logs' | Out-Null
Remove-Item $OutFile -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue

$inner = "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Script`" > $OutFile 2>&1"
$action = New-ScheduledTaskAction -Execute 'C:\Windows\System32\cmd.exe' -Argument "/c `"$inner`""
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit (New-TimeSpan -Minutes $TimeoutMinutes)

Register-ScheduledTask -TaskName $TaskName -Action $action -User $User -Password $Password `
    -RunLevel Highest -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName

Write-Host "TASK_STARTED name=$TaskName script=$Script out=$OutFile"

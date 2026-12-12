<#
2C-91-run-as-system.ps1
Wave 2C-rest helper: register and start an arbitrary lab script as a SYSTEM
scheduled task and return immediately. Same pattern as 2C-09-start-install.ps1,
generalised so long read-only operations (ScanHealth, RestoreHealth) and the
instrumented LCU install do not hold a guestcontrol session open.

Usage: -Script 'C:\lab\X.ps1' [-Arguments '...'] [-TaskName 2CRun]

The target script is responsible for writing its own result line to
C:\lab\logs\<something>.log and for the reboot if it needs one.
#>

param(
    [Parameter(Mandatory = $true)][string]$Script,
    [string]$Arguments = '',
    [string]$TaskName = '2CRun',
    [int]$TimeLimitHours = 3
)

$ErrorActionPreference = 'Stop'
$arg = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Script`""
if ($Arguments) { $arg = "$arg $Arguments" }
$action = New-ScheduledTaskAction -Execute 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Argument $arg
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit (New-TimeSpan -Hours $TimeLimitHours) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $TaskName -Action $action -User 'SYSTEM' -RunLevel Highest `
    -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName
Write-Host "2C_TASK_STARTED name=$TaskName script=$Script args=$Arguments"

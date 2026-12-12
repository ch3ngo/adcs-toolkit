<#
cleanup2-20-cu-diag.ps1
Diagnose why the 2COnlineCU task did not start the KB5136487 install, then
start it with a unique task name and confirm by the log timestamp.
#>
$ErrorActionPreference = 'Continue'
$outDir = 'C:\lab\export'; New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$out = "$outDir\cleanup2-cu-diag.txt"
"CU diag $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') host=$env:COMPUTERNAME" | Set-Content -Path $out -Encoding UTF8
function Say($s) { $s | Tee-Object -FilePath $out -Append | Out-Host }

Say '--- C:\lab CU scripts ---'
Get-ChildItem 'C:\lab\2C-*.ps1','C:\lab\updates\*.msu' | Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize | Out-String | ForEach-Object { Say $_ }
Say '--- existing task ---'
$t = Get-ScheduledTask -TaskName '2COnlineCU' -ErrorAction SilentlyContinue
if ($t) {
    Say ("State={0} User={1}" -f $t.State, $t.Principal.UserId)
    $ti = Get-ScheduledTaskInfo -TaskName '2COnlineCU' -ErrorAction SilentlyContinue
    Say ("LastRunTime={0} LastTaskResult=0x{1:X}" -f $ti.LastRunTime, $ti.LastTaskResult)
} else { Say 'no 2COnlineCU task' }
Say '--- current log tail ---'
Get-Content 'C:\lab\logs\2C-online-cu.log' -Tail 5 -ErrorAction SilentlyContinue | ForEach-Object { Say "  $_" }

Say '--- start with a unique task name ---'
$tag = 'latest-dc01-' + (Get-Date -Format 'HHmmss')
$kb = 'KB5136487'
$msu = 'windows10.0-kb5136487-x64_ca79fbc4a5343a56548f064ec951d91158a5e702.msu'
foreach ($f in @("C:\lab\logs\2C-online-cu.log", "C:\lab\logs\2C-svc-$kb-ssu.log", "C:\lab\logs\2C-svc-$kb-lcu.log")) { Remove-Item $f -Force -ErrorAction SilentlyContinue }
$arg = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\lab\2C-39-online-cu.ps1 -Kb $kb -Msu `"$msu`" -Tag $tag"
$action = New-ScheduledTaskAction -Execute 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Argument $arg
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 3) -MultipleInstances IgnoreNew
$name = "2COnlineCU-$tag"
Register-ScheduledTask -TaskName $name -Action $action -User 'SYSTEM' -RunLevel Highest -Settings $settings -Force | Out-Null
Say ("registered {0}; log exists before start={1}" -f $name, (Test-Path 'C:\lab\logs\2C-online-cu.log'))
Start-ScheduledTask -TaskName $name
for ($i = 0; $i -lt 15; $i++) {
    Start-Sleep -Seconds 2
    $logOk = (Test-Path 'C:\lab\logs\2C-online-cu.log')
    $st = (Get-ScheduledTask -TaskName $name).State
    if ($logOk -or $st -eq 'Running') { break }
}
$ti2 = Get-ScheduledTaskInfo -TaskName $name
Say ("state={0} lastRun={1} lastResult=0x{2:X} log_exists={3}" -f (Get-ScheduledTask -TaskName $name).State, $ti2.LastRunTime, $ti2.LastTaskResult, (Test-Path 'C:\lab\logs\2C-online-cu.log'))
if (Test-Path 'C:\lab\logs\2C-online-cu.log') {
    Say '--- new log head ---'
    Get-Content 'C:\lab\logs\2C-online-cu.log' -TotalCount 5 | ForEach-Object { Say "  $_" }
}
$confirmed = (Test-Path 'C:\lab\logs\2C-online-cu.log') -and ((Get-Item 'C:\lab\logs\2C-online-cu.log').LastWriteTime -gt (Get-Date).AddMinutes(-2))
Say ("START_CONFIRMED={0}" -f $(if ($confirmed) { 'YES' } else { 'NO' }))
Say 'RESULT: CLEANUP2_CU_DIAG_DONE'

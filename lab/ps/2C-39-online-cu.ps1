<#
2C-39-online-cu.ps1
Wave 2C-rest: run one cumulative update online in two instrumented passes
(SSU CAB, then LCU CAB) on a host whose servicing stack is known good.

Called as a SYSTEM scheduled task by the branch driver. 2C-34 does the work and
logs everything; the LCU pass reboots the guest when it succeeds.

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

$ErrorActionPreference = 'Continue'
$inst = 'C:\lab\2C-34-servicing-install.ps1'
$log = 'C:\lab\logs\2C-online-cu.log'
function Log { param([string]$s) $line = "{0} {1}" -f (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'), $s; Add-Content -Path $log -Value $line; Write-Host $line }

Set-Content -Path $log -Value "2C online CU $Kb tag=$Tag host=$env:COMPUTERNAME start=$(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')"
Log '--- SSU pass ---'
& $inst -Kb $Kb -Stage ssu -Msu $Msu -Tag $Tag -NoReboot
Log "ssu_pass_exit=$LASTEXITCODE"
$ssuOk = Select-String -Path "C:\lab\logs\2C-svc-$Kb-ssu.log" -Pattern 'INSTALL_RESULT=OK' -ErrorAction SilentlyContinue
if (-not $ssuOk) {
    Log 'SSU pass did not report OK, continuing to the LCU anyway (the LCU carries its own prerequisites)'
}
Log '--- LCU pass ---'
& $inst -Kb $Kb -Stage lcu -Msu $Msu -Tag $Tag
Log "lcu_pass_exit=$LASTEXITCODE"
if (Select-String -Path "C:\lab\logs\2C-svc-$Kb-lcu.log" -Pattern 'INSTALL_RESULT=OK' -ErrorAction SilentlyContinue) {
    Log 'CU_ONLINE_RESULT=OK'
} else {
    Log 'CU_ONLINE_RESULT=FAIL'
}
